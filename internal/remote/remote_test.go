package remote

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/builder"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/crypto"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/ssh"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/store"
	"github.com/pkg/sftp"
	xssh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func TestServerLocking(t *testing.T) {
	d := &Deployer{}

	unlock1, ok := d.TryLockServer(42)
	if !ok {
		t.Fatal("expected initial TryLockServer to succeed")
	}
	if _, ok2 := d.TryLockServer(42); ok2 {
		t.Fatal("expected second TryLockServer on same server to fail")
	}
	// Different server ID can still lock.
	unlockOther, okOther := d.TryLockServer(99)
	if !okOther {
		t.Fatal("expected TryLockServer on different server to succeed")
	}
	unlockOther()

	// Concurrent busy calls to Provision / IssueCert / IssueCertCloudflare / SyncFrpUsers return ErrServerBusy.
	s := store.Server{ID: 42, Domain: "a.example.com", CertEmail: "ops@example.com"}
	if _, err := d.Provision(s, "admin", nil); !errors.Is(err, ErrServerBusy) {
		t.Fatalf("Provision while locked = %v, want ErrServerBusy", err)
	}
	if _, err := d.IssueCert(s, false, "admin", nil); !errors.Is(err, ErrServerBusy) {
		t.Fatalf("IssueCert while locked = %v, want ErrServerBusy", err)
	}
	if _, err := d.IssueCertCloudflareFor(s, "a.example.com", "tok", "admin", nil); !errors.Is(err, ErrServerBusy) {
		t.Fatalf("IssueCertCloudflareFor while locked = %v, want ErrServerBusy", err)
	}
	if err := d.SyncFrpUsers(s); !errors.Is(err, ErrServerBusy) {
		t.Fatalf("SyncFrpUsers while locked = %v, want ErrServerBusy", err)
	}

	unlock1()
	// Idempotent second unlock must not panic.
	unlock1()

	unlock2 := d.LockServer(42)
	unlock2()
}

func TestRefreshAllCertsContextCanceled(t *testing.T) {
	d := &Deployer{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	errs := d.RefreshAllCertsContext(ctx)
	if len(errs) != 1 || !errors.Is(errs[0], context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", errs)
	}
}

type mockRemoteHost struct {
	host        string
	port        int
	hostKeyLine string
	handlers    sftp.Handlers
	cmds        []string
	mu          sync.Mutex
}

func startMockRemoteHost(t *testing.T, responder func(cmd string) (stdout string, exit uint32)) *mockRemoteHost {
	t.Helper()
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := xssh.NewSignerFromKey(hostPriv)
	hostKeyLine := strings.TrimSpace(string(xssh.MarshalAuthorizedKey(hostSigner.PublicKey())))
	handlers := sftp.InMemHandler()

	// Fake SSH agent so ssh.Dial with AuthKind="agent" succeeds in tests.
	sockPath := filepath.Join(t.TempDir(), "agent.sock")
	aln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen agent: %v", err)
	}
	t.Cleanup(func() { _ = aln.Close() })
	_, clientPriv, _ := ed25519.GenerateKey(rand.Reader)
	kr := agent.NewKeyring()
	_ = kr.Add(agent.AddedKey{PrivateKey: clientPriv})
	go func() {
		for {
			c, err := aln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				_ = agent.ServeAgent(kr, conn)
				_ = conn.Close()
			}(c)
		}
	}()
	t.Setenv("SSH_AUTH_SOCK", sockPath)

	cfg := &xssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}

	m := &mockRemoteHost{hostKeyLine: hostKeyLine, handlers: handlers}
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	m.host = host
	_, _ = fmt.Sscanf(portStr, "%d", &m.port)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sc, chans, reqs, err := xssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go xssh.DiscardRequests(reqs)
				for newChan := range chans {
					if newChan.ChannelType() != "session" {
						_ = newChan.Reject(xssh.UnknownChannelType, "unknown")
						continue
					}
					ch, sreqs, err := newChan.Accept()
					if err != nil {
						continue
					}
					go func(ch xssh.Channel, sreqs <-chan *xssh.Request) {
						defer ch.Close()
						for req := range sreqs {
							switch req.Type {
							case "exec":
								n := binary.BigEndian.Uint32(req.Payload[:4])
								cmd := string(req.Payload[4 : 4+n])
								m.mu.Lock()
								m.cmds = append(m.cmds, cmd)
								m.mu.Unlock()
								_ = req.Reply(true, nil)
								out, code := responder(cmd)
								if out != "" {
									_, _ = ch.Write([]byte(out))
								}
								var b [4]byte
								binary.BigEndian.PutUint32(b[:], code)
								_, _ = ch.SendRequest("exit-status", false, b[:])
								return
							case "subsystem":
								n := binary.BigEndian.Uint32(req.Payload[:4])
								if string(req.Payload[4:4+n]) == "sftp" {
									_ = req.Reply(true, nil)
									srv := sftp.NewRequestServer(ch, handlers)
									_ = srv.Serve()
									_ = srv.Close()
									return
								}
								_ = req.Reply(false, nil)
								return
							default:
								if req.WantReply {
									_ = req.Reply(false, nil)
								}
							}
						}
					}(ch, sreqs)
				}
			}(nc)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return m
}

func TestIsOurStackActive(t *testing.T) {
	// Active when only fp-multiuser-<project> is active.
	m := startMockRemoteHost(t, func(cmd string) (string, uint32) {
		if strings.Contains(cmd, "systemctl is-active 'frps-myproj'") &&
			strings.Contains(cmd, "systemctl is-active 'fp-multiuser-myproj'") {
			return "inactive\nactive\n", 0
		}
		return "inactive\n", 0
	})
	d := &Deployer{}
	c, _, err := d.dialSSH(store.Server{Host: m.host, SSHPort: m.port, SSHUser: "root", AuthKind: "agent"})
	if err != nil {
		t.Fatalf("dialSSH: %v", err)
	}
	defer c.Close()

	if !IsOurStackActive(c, "myproj") {
		t.Fatal("expected IsOurStackActive=true when fp-multiuser is active")
	}
	if IsOurStackActive(c, "other") {
		t.Fatal("expected IsOurStackActive=false for inactive project")
	}
}

func makeTestStoreAndSealer(t *testing.T) (*store.Store, *crypto.Sealer) {
	t.Helper()
	dir := t.TempDir()
	sealer, err := crypto.LoadOrCreateSealer(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("LoadOrCreateSealer: %v", err)
	}
	st, err := store.Open(filepath.Join(dir, "app.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	st.SetSealer(sealer)
	t.Cleanup(func() { _ = st.Close() })
	return st, sealer
}

func selfSignedCertPEM(t *testing.T) []byte {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Test CA"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestIssueCertPreservesExistingSSLConfigAndPersistsTOFU(t *testing.T) {
	st, sealer := makeTestStoreAndSealer(t)
	m := startMockRemoteHost(t, func(cmd string) (string, uint32) {
		switch {
		case cmd == "command -v certbot":
			return "/usr/bin/certbot\n", 0
		case strings.HasPrefix(cmd, "certbot "):
			return "ok\n", 0
		default:
			return "", 0
		}
	})

	srv, err := st.CreateServer(store.Server{
		Name: "s1", Host: m.host, SSHPort: m.port, SSHUser: "root", AuthKind: "agent",
		Project: "p1", RemoteBase: "/opt/frp", Domain: "a.example.com", CertEmail: "ops@example.com",
		BindPort: 9000, DashboardPort: 9001, VhostHTTPPort: 9002, FpmuPort: 9003,
	})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	// Seed in-memory remote filesystem with existing SSL nginx config & cert PEM.
	seedClient, err := ssh.Dial(SSHConfig(srv))
	if err != nil {
		t.Fatalf("seed dial: %v", err)
	}
	existingNginx := "# existing SSL config\nserver {\n  listen 443 ssl;\n  ssl_certificate /etc/letsencrypt/live/a.example.com/fullchain.pem;\n}\n"
	avail := "/etc/nginx/sites-available/a.example.com.conf"
	if err := seedClient.WriteFile(avail, []byte(existingNginx), 0o644); err != nil {
		t.Fatalf("seed nginx conf: %v", err)
	}
	if err := seedClient.WriteFile("/etc/letsencrypt/live/a.example.com/cert.pem", selfSignedCertPEM(t), 0o644); err != nil {
		t.Fatalf("seed cert.pem: %v", err)
	}
	_ = seedClient.Close()

	d := &Deployer{Store: st, Sealer: sealer}
	cert, err := d.IssueCert(srv, false, "admin", nil)
	if err != nil {
		t.Fatalf("IssueCert: %v", err)
	}
	if cert.Issuer != "Test CA" {
		t.Fatalf("cert.Issuer = %q, want Test CA", cert.Issuer)
	}

	// Verify existing SSL nginx config was NOT overwritten.
	verifyClient, err := ssh.Dial(SSHConfig(srv))
	if err != nil {
		t.Fatalf("verify dial: %v", err)
	}
	defer verifyClient.Close()
	gotNginx, err := verifyClient.ReadFile(avail)
	if err != nil {
		t.Fatalf("ReadFile avail: %v", err)
	}
	if string(gotNginx) != existingNginx {
		t.Fatalf("existing SSL nginx config was overwritten!\ngot:\n%s", gotNginx)
	}

	// Verify TOFU host key was persisted.
	gotSrv, err := st.GetServer(srv.ID)
	if err != nil {
		t.Fatalf("GetServer: %v", err)
	}
	if gotSrv.HostKey != m.hostKeyLine {
		t.Fatalf("HostKey not persisted via TOFU: got %q, want %q", gotSrv.HostKey, m.hostKeyLine)
	}
}

func makeFakeBuilder(t *testing.T) *builder.Builder {
	t.Helper()
	srcDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module example.com/fake\ngo 1.20\n"), 0o644)
	_ = os.WriteFile(filepath.Join(srcDir, "main.go"), []byte("package main\nfunc main(){}\n"), 0o644)
	fakeGo := filepath.Join(t.TempDir(), "fake-go.sh")
	_ = os.WriteFile(fakeGo, []byte("#!/bin/sh\nout=\"\"; while [ $# -gt 0 ]; do if [ \"$1\" = \"-o\" ]; then out=\"$2\"; shift 2; continue; fi; shift; done; printf '#!/bin/sh\\necho 0.54.0\\n' > \"$out\"\n"), 0o755)
	return &builder.Builder{GoBin: fakeGo, FRPSrcDir: srcDir, FpmuSrcDir: srcDir, CacheDir: t.TempDir()}
}

func TestProvisionVerifyRetriesAndFailureWhenNotListening(t *testing.T) {
	st, sealer := makeTestStoreAndSealer(t)
	bld := makeFakeBuilder(t)

	var ssCalls atomic.Int32
	var failSS atomic.Bool

	m := startMockRemoteHost(t, func(cmd string) (string, uint32) {
		switch {
		case cmd == "uname -s -r -m":
			return "Linux 6.8 x86_64\n", 0
		case cmd == "command -v systemctl":
			return "/usr/bin/systemctl\n", 0
		case strings.HasPrefix(cmd, "systemctl is-active "):
			return "active\n", 0
		case strings.Contains(cmd, "ss -ltnH | awk"):
			n := ssCalls.Add(1)
			if failSS.Load() || n < 3 {
				return "", 0
			}
			return "0.0.0.0:9000\n", 0
		default:
			return "", 0
		}
	})

	srv, err := st.CreateServer(store.Server{
		Name: "s2", Host: m.host, SSHPort: m.port, SSHUser: "root", AuthKind: "agent",
		Project: "p2", RemoteBase: "/opt/frp", Domain: "b.example.com",
		BindPort: 9000, DashboardPort: 9001, VhostHTTPPort: 9002, FpmuPort: 9003,
	})
	if err != nil {
		t.Fatal(err)
	}

	d := &Deployer{Store: st, Builder: bld, Sealer: sealer}

	// 1) Succeeds when ss returns listening on retry #3.
	readySrv, err := d.Provision(srv, "admin", nil)
	if err != nil {
		t.Fatalf("Provision failed: %v", err)
	}
	if readySrv.Status != "ready" {
		t.Fatalf("status = %q, want ready", readySrv.Status)
	}
	if ssCalls.Load() != 3 {
		t.Fatalf("expected 3 ss attempts, got %d", ssCalls.Load())
	}
	if readySrv.DashPassword == "" {
		t.Fatal("expected generated DashPassword to be persisted")
	}

	// 2) Fails (never marks ready) when bindPort stays NOT listening across all 5 retries.
	failSS.Store(true)
	ssCalls.Store(0)
	errSrv, err := d.Provision(readySrv, "admin", nil)
	if err == nil || !strings.Contains(err.Error(), "NOT listening") {
		t.Fatalf("expected NOT listening verify error, got %v", err)
	}
	if errSrv.Status != "error" {
		t.Fatalf("status = %q, want error", errSrv.Status)
	}
	if ssCalls.Load() != 5 {
		t.Fatalf("expected 5 ss attempts before failing, got %d", ssCalls.Load())
	}
}
