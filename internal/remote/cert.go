package remote

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"

	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/ssh"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/store"
)

const (
	certbotDeployHookDir  = "/etc/letsencrypt/renewal-hooks/deploy"
	certbotDeployHookPath = certbotDeployHookDir + "/reload-nginx.sh"
	certbotDeployHookBody = "#!/bin/sh\nset -eu\nnginx -t\nsystemctl reload nginx\n"
	certbotDeployHookMode = 0o755
)

// ensureCertbotNginxDeployHook installs the certbot deploy hook that tests and
// reloads nginx whenever a certificate is renewed.
func ensureCertbotNginxDeployHook(client *ssh.Client) error {
	if err := client.MkdirAll(certbotDeployHookDir); err != nil {
		return err
	}
	return client.WriteFile(certbotDeployHookPath, []byte(certbotDeployHookBody), certbotDeployHookMode)
}

func ensureNginxUpgradeMap(client *ssh.Client) error {
	return client.WriteFile(
		"/etc/nginx/conf.d/fdm-upgrade.conf",
		[]byte("map $http_upgrade $connection_upgrade { default upgrade; '' close; }\n"),
		0o644,
	)
}

// IssueCert installs the nginx server block for the server's domain, obtains (or
// renews) a Let's Encrypt certificate via certbot --nginx, then reads the cert
// back and records its metadata. staging uses LE's staging CA for testing.
func (d *Deployer) IssueCert(s store.Server, staging bool, actor string, log LogFn) (store.Cert, error) {
	unlock, ok := d.TryLockServer(s.ID)
	if !ok {
		return store.Cert{}, ErrServerBusy
	}
	defer unlock()

	step := func(phase string, ok bool, detail string) {
		if d.Store != nil {
			_ = d.Store.AddDeployEvent(s.ID, actor, phase, ok, detail)
		}
		if log != nil {
			log(phase, ok, detail)
		}
	}
	if s.Domain == "" {
		return store.Cert{}, fmt.Errorf("server has no domain configured")
	}
	if s.CertEmail == "" {
		return store.Cert{}, fmt.Errorf("server has no cert email configured")
	}

	client, s, err := d.dialSSH(s)
	if err != nil {
		return store.Cert{}, err
	}
	defer client.Close()

	if client.Out("command -v certbot") == "" {
		return store.Cert{}, fmt.Errorf("certbot not installed on remote")
	}

	// 1) nginx server block (do not clobber an existing SSL block).
	avail := "/etc/nginx/sites-available/" + s.Domain + ".conf"
	enabled := "/etc/nginx/sites-enabled/" + s.Domain + ".conf"
	hasSSL := false
	if existing, err := client.ReadFile(avail); err == nil && strings.Contains(string(existing), "ssl_certificate") {
		hasSSL = true
	}
	if !hasSSL {
		conf, err := render("nginx.conf.tmpl", s)
		if err != nil {
			return store.Cert{}, err
		}
		if err := ensureNginxUpgradeMap(client); err != nil {
			return store.Cert{}, fmt.Errorf("write nginx upgrade map: %w", err)
		}
		if err := client.WriteFile(avail, conf, 0o644); err != nil {
			return store.Cert{}, fmt.Errorf("write nginx conf: %w", err)
		}
		if _, err := client.MustRun(fmt.Sprintf("ln -sf %s %s", ssh.ShellQuote(avail), ssh.ShellQuote(enabled))); err != nil {
			return store.Cert{}, err
		}
		if out, err := client.MustRun("nginx -t 2>&1"); err != nil {
			return store.Cert{}, fmt.Errorf("nginx config test failed: %s", out)
		}
		if _, err := client.MustRun("systemctl reload nginx"); err != nil {
			return store.Cert{}, err
		}
		step("nginx", true, "server block for "+s.Domain+" installed")
	} else {
		step("nginx", true, "existing SSL server block preserved for "+s.Domain)
	}

	// 2) certbot issuance (idempotent; won't reissue a still-valid cert).
	if err := ensureCertbotNginxDeployHook(client); err != nil {
		return store.Cert{}, fmt.Errorf("write certbot deploy hook: %w", err)
	}
	stagingFlag := ""
	if staging {
		stagingFlag = " --staging"
	}
	cmd := fmt.Sprintf("certbot --nginx -d %s --non-interactive --agree-tos -m %s --redirect --keep-until-expiring%s 2>&1",
		ssh.ShellQuote(s.Domain), ssh.ShellQuote(s.CertEmail), stagingFlag)
	out, err := client.Run(cmd)
	if err != nil {
		return store.Cert{}, fmt.Errorf("run certbot: %w", err)
	}
	if out.Exit != 0 {
		return store.Cert{}, fmt.Errorf("certbot failed: %s", tail(out.Stdout+out.Stderr, 600))
	}
	step("certbot", true, "certificate obtained/renewed")

	// 3) Read the cert and record metadata.
	c, err := d.refreshCertFromRemote(client, s, s.Domain)
	if err != nil {
		return store.Cert{}, err
	}
	step("cert", true, fmt.Sprintf("expires in %d days", c.DaysRemaining()))
	return c, nil
}

// refreshCertFromRemote fetches the on-disk cert PEM for the given domain over
// sftp, compares it with the live TLS cert served on 127.0.0.1:443 (reloading
// nginx if :443 serves an older cert), and upserts the effective record keyed
// by (server, domain).
func (d *Deployer) refreshCertFromRemote(client *ssh.Client, s store.Server, domain string) (store.Cert, error) {
	certPath := "/etc/letsencrypt/live/" + domain + "/cert.pem"
	pemBytes, err := client.ReadFile(certPath)
	if err != nil {
		return store.Cert{}, fmt.Errorf("read cert: %w", err)
	}
	diskCert, err := parseCert(pemBytes)
	if err != nil {
		return store.Cert{}, err
	}

	liveCert, haveLive := probeLiveCert(client, domain)
	if haveLive && liveCert.NotAfter < diskCert.NotAfter {
		if _, err := client.MustRun("nginx -t && systemctl reload nginx"); err == nil {
			if reProbed, ok := probeLiveCert(client, domain); ok {
				liveCert = reProbed
			} else {
				haveLive = false
			}
		}
	}

	c := selectEffectiveCert(diskCert, liveCert, haveLive)
	c.ServerID = s.ID
	c.Domain = domain
	c.CertPath = certPath
	if err := d.Store.UpsertCert(c); err != nil {
		return store.Cert{}, err
	}
	return c, nil
}

// probeLiveCert inspects the TLS certificate served on the remote host's
// 127.0.0.1:443 for the given SNI domain. Returns (zero, false) if probing or
// parsing fails.
func probeLiveCert(client *ssh.Client, domain string) (store.Cert, bool) {
	cmd := fmt.Sprintf("openssl s_client -servername %s -connect 127.0.0.1:443 </dev/null 2>/dev/null | openssl x509",
		ssh.ShellQuote(domain))
	res, err := client.Run(cmd)
	if err != nil || res.Exit != 0 {
		return store.Cert{}, false
	}
	liveCert, err := parseCert([]byte(res.Stdout))
	if err != nil {
		return store.Cert{}, false
	}
	return liveCert, true
}

// selectEffectiveCert returns liveCert when a live probe succeeded and :443 is
// serving an older cert than diskCert; otherwise it returns diskCert.
func selectEffectiveCert(diskCert, liveCert store.Cert, haveLive bool) store.Cert {
	if haveLive && liveCert.NotAfter < diskCert.NotAfter {
		return liveCert
	}
	return diskCert
}

// RefreshAllCerts re-reads expiry for every deployed server that has a domain.
// Errors are returned per-server for logging; it never aborts the sweep.
func (d *Deployer) RefreshAllCerts() []error {
	return d.RefreshAllCertsContext(context.Background())
}

// RefreshAllCertsContext re-reads expiry for every deployed server that has a
// domain, stopping early if ctx is canceled.
func (d *Deployer) RefreshAllCertsContext(ctx context.Context) []error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return []error{err}
	}
	servers, err := d.Store.ListServers()
	if err != nil {
		return []error{err}
	}
	var errs []error
	for _, s := range servers {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		if s.Domain == "" || s.Status != "ready" {
			continue
		}
		if _, err := d.RefreshCert(s); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", s.Domain, err))
		}
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		if s.Domain2 != "" {
			if _, err := d.RefreshCertDomain(s, s.Domain2); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", s.Domain2, err))
			}
		}
	}
	return errs
}

// RefreshCert reconnects and re-reads the primary domain's cert.
func (d *Deployer) RefreshCert(s store.Server) (store.Cert, error) {
	return d.RefreshCertDomain(s, s.Domain)
}

// RefreshCertDomain re-reads the cert for a specific domain on the server (the
// primary or the optional secondary) for expiry tracking.
func (d *Deployer) RefreshCertDomain(s store.Server, domain string) (store.Cert, error) {
	client, s, err := d.dialSSH(s)
	if err != nil {
		return store.Cert{}, err
	}
	defer client.Close()
	return d.refreshCertFromRemote(client, s, domain)
}

// parseCert extracts metadata from a PEM certificate.
func parseCert(pemBytes []byte) (store.Cert, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return store.Cert{}, fmt.Errorf("no PEM block in certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return store.Cert{}, err
	}
	return store.Cert{
		Issuer:    cert.Issuer.CommonName,
		NotBefore: cert.NotBefore.Unix(),
		NotAfter:  cert.NotAfter.Unix(),
		Serial:    cert.SerialNumber.Text(16),
	}, nil
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return "…" + s[len(s)-n:]
}
