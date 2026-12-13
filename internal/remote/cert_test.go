package remote

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/ssh"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/store"
)

func selfSignedCertPEMWithExpiry(t *testing.T, cn string, serial int64, validFor time.Duration) []byte {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		Issuer:       pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(validFor),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestSelectEffectiveCert(t *testing.T) {
	disk := store.Cert{Issuer: "DiskCA", NotAfter: 2000, Serial: "aa"}
	olderLive := store.Cert{Issuer: "OldLiveCA", NotAfter: 1000, Serial: "bb"}
	sameLive := store.Cert{Issuer: "SameLiveCA", NotAfter: 2000, Serial: "cc"}
	newerLive := store.Cert{Issuer: "NewLiveCA", NotAfter: 3000, Serial: "dd"}

	if got := selectEffectiveCert(disk, olderLive, false); got.Serial != disk.Serial {
		t.Fatalf("haveLive=false: got serial %q, want %q", got.Serial, disk.Serial)
	}
	if got := selectEffectiveCert(disk, olderLive, true); got.Serial != olderLive.Serial {
		t.Fatalf("live < disk: got serial %q, want %q", got.Serial, olderLive.Serial)
	}
	if got := selectEffectiveCert(disk, sameLive, true); got.Serial != disk.Serial {
		t.Fatalf("live == disk: got serial %q, want %q", got.Serial, disk.Serial)
	}
	if got := selectEffectiveCert(disk, newerLive, true); got.Serial != disk.Serial {
		t.Fatalf("live > disk: got serial %q, want %q", got.Serial, disk.Serial)
	}
}

func TestEnsureCertbotNginxDeployHook(t *testing.T) {
	m := startMockRemoteHost(t, func(cmd string) (string, uint32) {
		return "", 0
	})
	d := &Deployer{}
	client, _, err := d.dialSSH(store.Server{Host: m.host, SSHPort: m.port, SSHUser: "root", AuthKind: "agent"})
	if err != nil {
		t.Fatalf("dialSSH: %v", err)
	}
	defer client.Close()

	if err := ensureCertbotNginxDeployHook(client); err != nil {
		t.Fatalf("ensureCertbotNginxDeployHook: %v", err)
	}

	got, err := client.ReadFile(certbotDeployHookPath)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", certbotDeployHookPath, err)
	}
	if string(got) != certbotDeployHookBody {
		t.Fatalf("hook body mismatch:\ngot:  %q\nwant: %q", string(got), certbotDeployHookBody)
	}

	if os.FileMode(certbotDeployHookMode) != 0o755 {
		t.Fatalf("certbotDeployHookMode = %04o, want 0755", certbotDeployHookMode)
	}
}

func TestIssueCertCloudflareInstallsDeployHookBeforeCertbot(t *testing.T) {
	st, sealer := makeTestStoreAndSealer(t)
	var hookPresentWhenCertbotRan atomic.Bool

	var m *mockRemoteHost
	var srv store.Server
	m = startMockRemoteHost(t, func(cmd string) (string, uint32) {
		switch {
		case strings.Contains(cmd, "certbot plugins"):
			return "1\n", 0
		case strings.HasPrefix(cmd, "certbot certonly"):
			// Check the in-memory SFTP tree right as certbot runs.
			if c, err := ssh.Dial(SSHConfig(srv)); err == nil {
				if body, err := c.ReadFile(certbotDeployHookPath); err == nil && string(body) == certbotDeployHookBody {
					hookPresentWhenCertbotRan.Store(true)
				}
				_ = c.Close()
			}
			return "ok\n", 0
		case strings.Contains(cmd, "openssl s_client"):
			return "", 1
		default:
			return "", 0
		}
	})

	var err error
	srv, err = st.CreateServer(store.Server{
		Name: "cf1", Host: m.host, SSHPort: m.port, SSHUser: "root", AuthKind: "agent",
		Project: "cfp", RemoteBase: "/opt/frp", Domain: "cf.example.com", CertEmail: "ops@example.com",
		BindPort: 9000, DashboardPort: 9001, VhostHTTPPort: 9002, FpmuPort: 9003,
	})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	seedClient, err := ssh.Dial(SSHConfig(srv))
	if err != nil {
		t.Fatalf("seed dial: %v", err)
	}
	if err := seedClient.WriteFile("/etc/letsencrypt/live/cf.example.com/cert.pem", selfSignedCertPEMWithExpiry(t, "CF CA", 11, 60*24*time.Hour), 0o644); err != nil {
		t.Fatalf("seed cert.pem: %v", err)
	}
	_ = seedClient.Close()

	d := &Deployer{Store: st, Sealer: sealer}
	if _, err := d.IssueCertCloudflareFor(srv, "cf.example.com", "cf-test-token", "admin", nil); err != nil {
		t.Fatalf("IssueCertCloudflareFor: %v", err)
	}
	if !hookPresentWhenCertbotRan.Load() {
		t.Fatalf("expected %s to exist before certbot certonly ran", certbotDeployHookPath)
	}
}

func TestRefreshCertFromRemoteLive443ComparisonAndReload(t *testing.T) {
	diskPEM := selfSignedCertPEMWithExpiry(t, "Renewed Disk CA", 0x20, 60*24*time.Hour)
	oldLivePEM := selfSignedCertPEMWithExpiry(t, "Stale Live CA", 0x10, 10*24*time.Hour)

	t.Run("reloads nginx and picks up renewed live cert", func(t *testing.T) {
		st, sealer := makeTestStoreAndSealer(t)
		var reloaded atomic.Bool
		m := startMockRemoteHost(t, func(cmd string) (string, uint32) {
			switch {
			case strings.Contains(cmd, "openssl s_client"):
				if reloaded.Load() {
					return string(diskPEM), 0
				}
				return string(oldLivePEM), 0
			case cmd == "nginx -t && systemctl reload nginx":
				reloaded.Store(true)
				return "", 0
			default:
				return "", 0
			}
		})
		srv, err := st.CreateServer(store.Server{
			Name: "s-reload", Host: m.host, SSHPort: m.port, SSHUser: "root", AuthKind: "agent",
			Project: "pr1", RemoteBase: "/opt/frp", Domain: "reload.example.com",
			BindPort: 9000, DashboardPort: 9001, VhostHTTPPort: 9002, FpmuPort: 9003,
		})
		if err != nil {
			t.Fatal(err)
		}
		d := &Deployer{Store: st, Sealer: sealer}
		client, srv, err := d.dialSSH(srv)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()

		if err := client.WriteFile("/etc/letsencrypt/live/reload.example.com/cert.pem", diskPEM, 0o644); err != nil {
			t.Fatal(err)
		}
		got, err := d.refreshCertFromRemote(client, srv, "reload.example.com")
		if err != nil {
			t.Fatalf("refreshCertFromRemote: %v", err)
		}
		if !reloaded.Load() {
			t.Fatal("expected nginx -t && systemctl reload nginx to run")
		}
		if got.Issuer != "Renewed Disk CA" || got.Serial != "20" {
			t.Fatalf("got Issuer=%q Serial=%q, want Renewed Disk CA / 20", got.Issuer, got.Serial)
		}
		stored, err := st.GetCert(srv.ID, "reload.example.com")
		if err != nil {
			t.Fatal(err)
		}
		if stored.Serial != "20" {
			t.Fatalf("stored Serial=%q, want 20", stored.Serial)
		}
	})

	t.Run("records live cert when 443 stays stale after reload", func(t *testing.T) {
		st, sealer := makeTestStoreAndSealer(t)
		var reloadCalls atomic.Int32
		m := startMockRemoteHost(t, func(cmd string) (string, uint32) {
			switch {
			case strings.Contains(cmd, "openssl s_client"):
				return string(oldLivePEM), 0
			case cmd == "nginx -t && systemctl reload nginx":
				reloadCalls.Add(1)
				return "", 0
			default:
				return "", 0
			}
		})
		srv, err := st.CreateServer(store.Server{
			Name: "s-stale", Host: m.host, SSHPort: m.port, SSHUser: "root", AuthKind: "agent",
			Project: "pr2", RemoteBase: "/opt/frp", Domain: "stale.example.com",
			BindPort: 9000, DashboardPort: 9001, VhostHTTPPort: 9002, FpmuPort: 9003,
		})
		if err != nil {
			t.Fatal(err)
		}
		d := &Deployer{Store: st, Sealer: sealer}
		client, srv, err := d.dialSSH(srv)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()

		if err := client.WriteFile("/etc/letsencrypt/live/stale.example.com/cert.pem", diskPEM, 0o644); err != nil {
			t.Fatal(err)
		}
		got, err := d.refreshCertFromRemote(client, srv, "stale.example.com")
		if err != nil {
			t.Fatalf("refreshCertFromRemote: %v", err)
		}
		if reloadCalls.Load() != 1 {
			t.Fatalf("reloadCalls = %d, want 1", reloadCalls.Load())
		}
		if got.Issuer != "Stale Live CA" || got.Serial != "10" {
			t.Fatalf("got Issuer=%q Serial=%q, want Stale Live CA / 10", got.Issuer, got.Serial)
		}
		stored, err := st.GetCert(srv.ID, "stale.example.com")
		if err != nil {
			t.Fatal(err)
		}
		if stored.Serial != "10" {
			t.Fatalf("stored Serial=%q, want 10", stored.Serial)
		}
	})

	t.Run("falls back to disk cert when 443 probe returns no PEM", func(t *testing.T) {
		st, sealer := makeTestStoreAndSealer(t)
		var reloadCalls atomic.Int32
		m := startMockRemoteHost(t, func(cmd string) (string, uint32) {
			switch {
			case strings.Contains(cmd, "openssl s_client"):
				return "", 1
			case cmd == "nginx -t && systemctl reload nginx":
				reloadCalls.Add(1)
				return "", 0
			default:
				return "", 0
			}
		})
		srv, err := st.CreateServer(store.Server{
			Name: "s-fallback", Host: m.host, SSHPort: m.port, SSHUser: "root", AuthKind: "agent",
			Project: "pr3", RemoteBase: "/opt/frp", Domain: "fallback.example.com",
			BindPort: 9000, DashboardPort: 9001, VhostHTTPPort: 9002, FpmuPort: 9003,
		})
		if err != nil {
			t.Fatal(err)
		}
		d := &Deployer{Store: st, Sealer: sealer}
		client, srv, err := d.dialSSH(srv)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()

		if err := client.WriteFile("/etc/letsencrypt/live/fallback.example.com/cert.pem", diskPEM, 0o644); err != nil {
			t.Fatal(err)
		}
		got, err := d.refreshCertFromRemote(client, srv, "fallback.example.com")
		if err != nil {
			t.Fatalf("refreshCertFromRemote: %v", err)
		}
		if reloadCalls.Load() != 0 {
			t.Fatalf("reloadCalls = %d, want 0 when probe fails", reloadCalls.Load())
		}
		if got.Issuer != "Renewed Disk CA" || got.Serial != "20" {
			t.Fatalf("got Issuer=%q Serial=%q, want Renewed Disk CA / 20", got.Issuer, got.Serial)
		}
	})
}

func TestIssueCertInstallsDeployHookBeforeCertbot(t *testing.T) {
	st, sealer := makeTestStoreAndSealer(t)
	var hookPresentWhenCertbotRan atomic.Bool

	var srv store.Server
	m := startMockRemoteHost(t, func(cmd string) (string, uint32) {
		switch {
		case cmd == "command -v certbot":
			return "/usr/bin/certbot\n", 0
		case strings.HasPrefix(cmd, "certbot "):
			if c, err := ssh.Dial(SSHConfig(srv)); err == nil {
				if body, err := c.ReadFile(certbotDeployHookPath); err == nil && string(body) == certbotDeployHookBody {
					hookPresentWhenCertbotRan.Store(true)
				}
				_ = c.Close()
			}
			return "ok\n", 0
		case strings.Contains(cmd, "openssl s_client"):
			return "", 1
		default:
			return "", 0
		}
	})

	var err error
	srv, err = st.CreateServer(store.Server{
		Name: "ic1", Host: m.host, SSHPort: m.port, SSHUser: "root", AuthKind: "agent",
		Project: "icp", RemoteBase: "/opt/frp", Domain: "ic.example.com", CertEmail: "ops@example.com",
		BindPort: 9000, DashboardPort: 9001, VhostHTTPPort: 9002, FpmuPort: 9003,
	})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	seedClient, err := ssh.Dial(SSHConfig(srv))
	if err != nil {
		t.Fatalf("seed dial: %v", err)
	}
	if err := seedClient.WriteFile("/etc/letsencrypt/live/ic.example.com/cert.pem", selfSignedCertPEMWithExpiry(t, "IC CA", 12, 60*24*time.Hour), 0o644); err != nil {
		t.Fatalf("seed cert.pem: %v", err)
	}
	_ = seedClient.Close()

	d := &Deployer{Store: st, Sealer: sealer}
	if _, err := d.IssueCert(srv, false, "admin", nil); err != nil {
		t.Fatalf("IssueCert: %v", err)
	}
	if !hookPresentWhenCertbotRan.Load() {
		t.Fatalf("expected %s to exist before certbot ran", certbotDeployHookPath)
	}
}
