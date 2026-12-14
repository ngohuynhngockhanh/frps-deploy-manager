package remote

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/ssh"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/store"
	"github.com/pkg/sftp"
	xssh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// modeTrackingFileCmd wraps an sftp.FileCmder to track chmod modes through atomic renames.
type modeTrackingFileCmd struct {
	inner sftp.FileCmder
	mu    sync.Mutex
	modes map[string]os.FileMode
}

func (m *modeTrackingFileCmd) Filecmd(r *sftp.Request) error {
	if err := m.inner.Filecmd(r); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.modes == nil {
		m.modes = make(map[string]os.FileMode)
	}
	switch r.Method {
	case "Setstat":
		if r.AttrFlags().Permissions {
			m.modes[r.Filepath] = r.Attributes().FileMode().Perm()
		}
	case "Rename":
		if mode, ok := m.modes[r.Filepath]; ok {
			m.modes[r.Target] = mode
			delete(m.modes, r.Filepath)
		}
	case "Remove":
		delete(m.modes, r.Filepath)
	}
	return nil
}

func (m *modeTrackingFileCmd) PosixRename(r *sftp.Request) error {
	r2 := &sftp.Request{
		Method:   "Rename",
		Filepath: r.Filepath,
		Target:   r.Target,
	}
	if err := m.inner.Filecmd(r2); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.modes != nil {
		if mode, ok := m.modes[r.Filepath]; ok {
			m.modes[r.Target] = mode
			delete(m.modes, r.Filepath)
		}
	}
	return nil
}

func (m *modeTrackingFileCmd) modeOf(path string) (os.FileMode, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	mode, ok := m.modes[path]
	return mode, ok
}

func startMockRemoteHostWithModes(t *testing.T, responder func(cmd string) (string, uint32)) (*mockRemoteHost, *modeTrackingFileCmd) {
	t.Helper()
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := xssh.NewSignerFromKey(hostPriv)
	hostKeyLine := strings.TrimSpace(string(xssh.MarshalAuthorizedKey(hostSigner.PublicKey())))
	baseHandlers := sftp.InMemHandler()
	tracker := &modeTrackingFileCmd{inner: baseHandlers.FileCmd}
	handlers := sftp.Handlers{
		FileGet:  baseHandlers.FileGet,
		FilePut:  baseHandlers.FilePut,
		FileCmd:  tracker,
		FileList: baseHandlers.FileList,
	}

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
	return m, tracker
}

func TestProvisionHappyPathModesEventsAndConcurrentEditPreserved(t *testing.T) {
	st, sealer := makeTestStoreAndSealer(t)
	bld := makeFakeBuilder(t)

	var srv store.Server
	var concurrentEditDone atomic.Bool
	var m *mockRemoteHost
	var tracker *modeTrackingFileCmd
	m, tracker = startMockRemoteHostWithModes(t, func(cmd string) (string, uint32) {
		switch {
		case cmd == "uname -s -r -m":
			return "Linux 6.8 x86_64\n", 0
		case cmd == "command -v systemctl":
			return "/usr/bin/systemctl\n", 0
		case strings.HasPrefix(cmd, "{ systemctl is-active"):
			return "inactive\ninactive\n", 0
		case cmd == "systemctl daemon-reload":
			// Simulate concurrent operator metadata edit mid-provision to verify targeted updates don't clobber it.
			cur, err := st.GetServer(srv.ID)
			if err == nil {
				cur.Name = "renamed-mid-provision"
				cur.CertEmail = "updated-ops@example.com"
				if err := st.UpdateServer(cur); err == nil {
					concurrentEditDone.Store(true)
				}
			}
			return "", 0
		case strings.HasPrefix(cmd, "systemctl is-active "):
			return "active\n", 0
		case strings.Contains(cmd, "ss -ltnH | awk"):
			return "0.0.0.0:9000\n", 0
		default:
			return "", 0
		}
	})

	var err error
	srv, err = st.CreateServer(store.Server{
		Name: "vps-alpha", Host: m.host, SSHPort: m.port, SSHUser: "root", AuthKind: "agent",
		Project: "proj1", RemoteBase: "/opt/frp", Domain: "alpha.example.com",
		BindPort: 9000, DashboardPort: 9001, VhostHTTPPort: 9002, FpmuPort: 9003,
		NatPortStart: 10000, NatPortEnd: 20000, MaxPortsPerClient: 20, DashUser: "admin",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Seed 2 enabled frp users (unsorted insertion order) and 1 disabled user.
	bobEnc, err := sealer.Seal([]byte("bob-tok"))
	if err != nil {
		t.Fatal(err)
	}
	aliceEnc, err := sealer.Seal([]byte("alice-tok"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddFrpUser(srv.ID, "bob", bobEnc, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddFrpUser(srv.ID, "alice", aliceEnc, 0); err != nil {
		t.Fatal(err)
	}

	var phases []string
	d := &Deployer{Store: st, Builder: bld, Sealer: sealer}
	res, err := d.Provision(srv, "operator1", func(phase string, ok bool, _ string) {
		if !ok {
			t.Errorf("unexpected failed phase %s", phase)
		}
		phases = append(phases, phase)
	})
	if err != nil {
		t.Fatalf("Provision failed: %v", err)
	}
	if !concurrentEditDone.Load() {
		t.Fatal("concurrent edit did not execute")
	}
	if res.Status != "ready" || res.FrpsVersion != "0.54.0" || res.LastDeployedAt == 0 {
		t.Fatalf("unexpected provision result: %+v", res)
	}
	if res.HostKey != m.hostKeyLine {
		t.Fatalf("TOFU host key = %q, want %q", res.HostKey, m.hostKeyLine)
	}
	if res.DashPassword == "" {
		t.Fatal("expected DashPassword generated")
	}

	// Verify DB preserved concurrent metadata edits AND targeted provision updates.
	stored, err := st.GetServer(srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Name != "renamed-mid-provision" || stored.CertEmail != "updated-ops@example.com" {
		t.Fatalf("concurrent metadata edit was clobbered: %+v", stored)
	}
	if stored.HostKey != m.hostKeyLine || stored.DashPassword != res.DashPassword || stored.Status != "ready" {
		t.Fatalf("targeted updates missing from DB: %+v", stored)
	}

	// Verify deploy_events recorded for all steps.
	events, err := st.RecentDeployEvents(srv.ID, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) < 10 {
		t.Fatalf("expected >=10 deploy_events, got %d", len(events))
	}
	wantPhases := []string{"connect", "facts", "mkdir", "build", "upload", "tokens", "frps.ini", "units", "start", "verify", "done"}
	if strings.Join(phases, ",") != strings.Join(wantPhases, ",") {
		t.Fatalf("phases = %v, want %v", phases, wantPhases)
	}

	// Verify uploaded artifacts, configs, units, and exact file modes.
	rc, err := ssh.Dial(SSHConfig(stored))
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()

	for path, wantMode := range map[string]os.FileMode{
		"/opt/frp/proj1/bin/frps":                        0o755,
		"/opt/frp/proj1/bin/fp-multiuser":                0o755,
		"/opt/frp/proj1/conf/tokens.txt":                 0o600,
		"/opt/frp/proj1/conf/frps.ini":                   0o600,
		"/etc/systemd/system/fp-multiuser-proj1.service": 0o644,
		"/etc/systemd/system/frps-proj1.service":         0o644,
	} {
		mode, ok := tracker.modeOf(path)
		if !ok || mode != wantMode {
			t.Errorf("mode(%s) = (%04o, %v), want %04o", path, mode, ok, wantMode)
		}
	}
	tokBytes, err := rc.ReadFile("/opt/frp/proj1/conf/tokens.txt")
	if err != nil || string(tokBytes) != "alice=alice-tok\nbob=bob-tok\n" {
		t.Fatalf("tokens.txt = (%q, %v)", tokBytes, err)
	}
	iniBytes, err := rc.ReadFile("/opt/frp/proj1/conf/frps.ini")
	if err != nil || !strings.Contains(string(iniBytes), "dashboard_pwd = "+res.DashPassword) {
		t.Fatalf("frps.ini missing DashPassword: %q (err=%v)", iniBytes, err)
	}
}

func TestProvisionPortConflictAndStackActiveRedeploy(t *testing.T) {
	t.Run("foreign port conflict aborts", func(t *testing.T) {
		st, sealer := makeTestStoreAndSealer(t)
		bld := makeFakeBuilder(t)
		m := startMockRemoteHost(t, func(cmd string) (string, uint32) {
			switch {
			case cmd == "uname -s -r -m":
				return "Linux 6.8 x86_64\n", 0
			case cmd == "command -v systemctl":
				return "/usr/bin/systemctl\n", 0
			case strings.Contains(cmd, "ss -ltnH 2>/dev/null"):
				return "LISTEN 0 128 0.0.0.0:9000 0.0.0.0:*\n", 0
			case strings.HasPrefix(cmd, "{ systemctl is-active"):
				return "inactive\ninactive\n", 0
			default:
				return "", 0
			}
		})
		srv, err := st.CreateServer(store.Server{
			Name: "conflict", Host: m.host, SSHPort: m.port, SSHUser: "root", AuthKind: "agent",
			Project: "pconf", RemoteBase: "/opt/frp",
			BindPort: 9000, DashboardPort: 9001, VhostHTTPPort: 9002, FpmuPort: 9003,
		})
		if err != nil {
			t.Fatal(err)
		}
		d := &Deployer{Store: st, Builder: bld, Sealer: sealer}
		res, err := d.Provision(srv, "admin", nil)
		if err == nil || !strings.Contains(err.Error(), "port-check") || !strings.Contains(err.Error(), "9000") {
			t.Fatalf("expected port-check conflict error, got (%+v, %v)", res, err)
		}
		if res.Status != "error" {
			t.Fatalf("status = %q, want error", res.Status)
		}
	})

	t.Run("fp-multiuser active while frps inactive passes redeploy guard", func(t *testing.T) {
		st, sealer := makeTestStoreAndSealer(t)
		bld := makeFakeBuilder(t)
		m := startMockRemoteHost(t, func(cmd string) (string, uint32) {
			switch {
			case cmd == "uname -s -r -m":
				return "Linux 6.8 x86_64\n", 0
			case cmd == "command -v systemctl":
				return "/usr/bin/systemctl\n", 0
			case strings.Contains(cmd, "ss -ltnH 2>/dev/null"):
				return "LISTEN 0 128 0.0.0.0:9003 0.0.0.0:*\n", 0
			case strings.HasPrefix(cmd, "{ systemctl is-active"):
				// frps inactive, fp-multiuser active!
				return "inactive\nactive\n", 0
			case strings.HasPrefix(cmd, "systemctl is-active "):
				return "active\n", 0
			case strings.Contains(cmd, "ss -ltnH | awk"):
				return "0.0.0.0:9000\n", 0
			default:
				return "", 0
			}
		})
		srv, err := st.CreateServer(store.Server{
			Name: "redeploy", Host: m.host, SSHPort: m.port, SSHUser: "root", AuthKind: "agent",
			Project: "predep", RemoteBase: "/opt/frp",
			BindPort: 9000, DashboardPort: 9001, VhostHTTPPort: 9002, FpmuPort: 9003,
		})
		if err != nil {
			t.Fatal(err)
		}
		d := &Deployer{Store: st, Builder: bld, Sealer: sealer}
		res, err := d.Provision(srv, "admin", nil)
		if err != nil {
			t.Fatalf("expected redeploy to succeed, got %v", err)
		}
		if res.Status != "ready" {
			t.Fatalf("status = %q, want ready", res.Status)
		}
	})

	t.Run("no systemd and inactive services fail cleanly", func(t *testing.T) {
		st, sealer := makeTestStoreAndSealer(t)
		bld := makeFakeBuilder(t)
		var hasSystemd atomic.Bool
		var frpsFail atomic.Bool
		m := startMockRemoteHost(t, func(cmd string) (string, uint32) {
			switch {
			case cmd == "uname -s -r -m":
				return "Linux 6.8 x86_64\n", 0
			case cmd == "command -v systemctl":
				if hasSystemd.Load() {
					return "/usr/bin/systemctl\n", 0
				}
				return "", 0
			case strings.HasPrefix(cmd, "systemctl is-active 'frps-") && frpsFail.Load():
				return "failed\n", 0
			case strings.HasPrefix(cmd, "systemctl is-active "):
				return "active\n", 0
			default:
				return "", 0
			}
		})
		srv, err := st.CreateServer(store.Server{
			Name: "nosysd", Host: m.host, SSHPort: m.port, SSHUser: "root", AuthKind: "agent",
			Project: "pns", RemoteBase: "/opt/frp",
			BindPort: 9000, DashboardPort: 9001, VhostHTTPPort: 9002, FpmuPort: 9003,
		})
		if err != nil {
			t.Fatal(err)
		}
		d := &Deployer{Store: st, Builder: bld, Sealer: sealer}
		if _, err := d.Provision(srv, "admin", nil); err == nil || !strings.Contains(err.Error(), "systemd not available") {
			t.Fatalf("expected systemd not available, got %v", err)
		}

		hasSystemd.Store(true)
		frpsFail.Store(true)
		if _, err := d.Provision(srv, "admin", nil); err == nil || !strings.Contains(err.Error(), "frps not active") {
			t.Fatalf("expected frps not active, got %v", err)
		}
	})
}

func TestSyncFrpUsers(t *testing.T) {
	st, sealer := makeTestStoreAndSealer(t)
	var failRestart atomic.Bool
	m := startMockRemoteHost(t, func(cmd string) (string, uint32) {
		if strings.HasPrefix(cmd, "systemctl restart ") && failRestart.Load() {
			return "restart failed", 1
		}
		return "", 0
	})
	srv, err := st.CreateServer(store.Server{
		Name: "sync1", Host: m.host, SSHPort: m.port, SSHUser: "root", AuthKind: "agent",
		Project: "psync", RemoteBase: "/opt/frp",
		BindPort: 9000, DashboardPort: 9001, VhostHTTPPort: 9002, FpmuPort: 9003,
	})
	if err != nil {
		t.Fatal(err)
	}
	tokEnc, _ := sealer.Seal([]byte("tok-1"))
	_, _ = st.AddFrpUser(srv.ID, "u1", tokEnc, 0)

	d := &Deployer{Store: st, Sealer: sealer}
	if err := d.SyncFrpUsers(srv); err != nil {
		t.Fatalf("SyncFrpUsers: %v", err)
	}
	rc, err := ssh.Dial(SSHConfig(srv))
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	got, err := rc.ReadFile("/opt/frp/psync/conf/tokens.txt")
	if err != nil || string(got) != "u1=tok-1\n" {
		t.Fatalf("tokens.txt = (%q, %v)", got, err)
	}

	failRestart.Store(true)
	if err := d.SyncFrpUsers(srv); err == nil || !strings.Contains(err.Error(), "restart fp-multiuser") {
		t.Fatalf("expected restart fp-multiuser error, got %v", err)
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPointDNSAndPointDNSFor(t *testing.T) {
	var cfCalls []string
	var upserted []string
	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cfCalls = append(cfCalls, r.Method+" "+r.URL.RequestURI())
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/client/v4/zones":
			if r.URL.Query().Get("name") == "example.com" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true,
					"result":  []map[string]string{{"id": "z123", "name": "example.com"}},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []any{}})
		case r.Method == http.MethodGet && r.URL.Path == "/client/v4/zones/z123/dns_records":
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []any{}})
		case r.Method == http.MethodPost && r.URL.Path == "/client/v4/zones/z123/dns_records":
			var body struct {
				Name    string `json:"name"`
				Content string `json:"content"`
				Proxied bool   `json:"proxied"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			upserted = append(upserted, fmt.Sprintf("%s=%s(proxied=%v)", body.Name, body.Content, body.Proxied))
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{"id": "rec1"}})
		default:
			t.Fatalf("unexpected CF API call: %s %s", r.Method, r.URL.String())
		}
	}))
	defer cfSrv.Close()

	origTransport := http.DefaultTransport
	http.DefaultTransport = roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "api.cloudflare.com" {
			cloned := req.Clone(req.Context())
			cloned.URL.Scheme = "http"
			cloned.URL.Host = strings.TrimPrefix(cfSrv.URL, "http://")
			cloned.Host = cloned.URL.Host
			return cfSrv.Client().Transport.RoundTrip(cloned)
		}
		return origTransport.RoundTrip(req)
	})
	t.Cleanup(func() { http.DefaultTransport = origTransport })

	var ipOut atomic.Value
	ipOut.Store("203.0.113.55\n")
	m := startMockRemoteHost(t, func(cmd string) (string, uint32) {
		if strings.Contains(cmd, "api.ipify.org") {
			return ipOut.Load().(string), 0
		}
		return "", 0
	})

	d := &Deployer{CFToken: "global-cf-tok"}
	srv := store.Server{Host: m.host, SSHPort: m.port, SSHUser: "root", AuthKind: "agent", Domain: "vps.example.com"}

	// Error cases.
	if _, err := (&Deployer{}).PointDNS(srv); err == nil || !strings.Contains(err.Error(), "no Cloudflare token") {
		t.Fatalf("expected no Cloudflare token error, got %v", err)
	}
	if _, err := d.PointDNS(store.Server{Host: m.host, SSHPort: m.port, SSHUser: "root", AuthKind: "agent"}); err == nil || !strings.Contains(err.Error(), "no domain") {
		t.Fatalf("expected no domain error, got %v", err)
	}

	// Bad IP from ipify.
	ipOut.Store("html-error")
	if _, err := d.PointDNS(srv); err == nil || !strings.Contains(err.Error(), "VPS public IP") {
		t.Fatalf("expected bad IP error, got %v", err)
	}

	// Happy path via PointDNS (uses global token) and PointDNSFor (per-server token).
	ipOut.Store("203.0.113.55\n")
	ip, err := d.PointDNS(srv)
	if err != nil || ip != "203.0.113.55" {
		t.Fatalf("PointDNS = (%q, %v)", ip, err)
	}
	wantUpserts := []string{
		"vps.example.com=203.0.113.55(proxied=false)",
		"*.vps.example.com=203.0.113.55(proxied=false)",
	}
	if strings.Join(upserted, ",") != strings.Join(wantUpserts, ",") {
		t.Fatalf("upserted = %v, want %v", upserted, wantUpserts)
	}

	upserted = nil
	srv.CFToken = "per-srv-tok"
	if ip2, err := d.PointDNSFor(srv, "alt.example.com", srv.CFToken); err != nil || ip2 != "203.0.113.55" {
		t.Fatalf("PointDNSFor = (%q, %v)", ip2, err)
	}
	if len(upserted) != 2 || !strings.HasPrefix(upserted[0], "alt.example.com=") || !strings.HasPrefix(upserted[1], "*.alt.example.com=") {
		t.Fatalf("unexpected PointDNSFor upserts: %v", upserted)
	}
}

func TestRefreshCertAndRefreshAllCerts(t *testing.T) {
	st, sealer := makeTestStoreAndSealer(t)
	cert1PEM := selfSignedCertPEMWithExpiry(t, "Primary CA", 0x31, 45*24*time.Hour)
	cert2PEM := selfSignedCertPEMWithExpiry(t, "Secondary CA", 0x32, 30*24*time.Hour)

	m := startMockRemoteHost(t, func(cmd string) (string, uint32) {
		if strings.Contains(cmd, "openssl s_client") {
			return "", 1
		}
		return "", 0
	})

	sReady, err := st.CreateServer(store.Server{
		Name: "r1", Host: m.host, SSHPort: m.port, SSHUser: "root", AuthKind: "agent",
		Project: "pr1", RemoteBase: "/opt/frp", Domain: "d1.example.com", Domain2: "d2.example.com",
		BindPort: 9000, DashboardPort: 9001, VhostHTTPPort: 9002, FpmuPort: 9003,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = st.UpdateServerStatus(sReady.ID, "ready")
	sReady.Status = "ready"

	// Missing cert on sMissing will produce a non-fatal per-server error in RefreshAllCerts.
	sMissing, err := st.CreateServer(store.Server{
		Name: "r2", Host: m.host, SSHPort: m.port, SSHUser: "root", AuthKind: "agent",
		Project: "pr2", RemoteBase: "/opt/frp", Domain: "missing.example.com",
		BindPort: 9010, DashboardPort: 9011, VhostHTTPPort: 9012, FpmuPort: 9013,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = st.UpdateServerStatus(sMissing.ID, "ready")

	// Pending server and domainless server must be skipped.
	_, _ = st.CreateServer(store.Server{
		Name: "r3-pending", Host: m.host, SSHPort: m.port, SSHUser: "root", AuthKind: "agent",
		Project: "pr3", RemoteBase: "/opt/frp", Domain: "skip.example.com",
		BindPort: 9020, DashboardPort: 9021, VhostHTTPPort: 9022, FpmuPort: 9023,
	})

	rc, err := ssh.Dial(SSHConfig(sReady))
	if err != nil {
		t.Fatal(err)
	}
	_ = rc.WriteFile("/etc/letsencrypt/live/d1.example.com/cert.pem", cert1PEM, 0o644)
	_ = rc.WriteFile("/etc/letsencrypt/live/d2.example.com/cert.pem", cert2PEM, 0o644)
	_ = rc.Close()

	d := &Deployer{Store: st, Sealer: sealer}

	// Single RefreshCert & RefreshCertDomain.
	c1, err := d.RefreshCert(sReady)
	if err != nil || c1.Issuer != "Primary CA" {
		t.Fatalf("RefreshCert = (%+v, %v)", c1, err)
	}
	c2, err := d.RefreshCertDomain(sReady, "d2.example.com")
	if err != nil || c2.Issuer != "Secondary CA" {
		t.Fatalf("RefreshCertDomain = (%+v, %v)", c2, err)
	}

	// RefreshAllCerts sweeps both servers and reports only missing.example.com error.
	errs := d.RefreshAllCerts()
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "missing.example.com") {
		t.Fatalf("RefreshAllCerts errs = %v, want 1 error for missing.example.com", errs)
	}
	// RefreshAllCertsContext with nil context works identically.
	if errs2 := d.RefreshAllCertsContext(nil); len(errs2) != 1 {
		t.Fatalf("RefreshAllCertsContext(nil) errs = %v", errs2)
	}

	// Mid-sweep context cancellation stops before refreshing remaining domains/servers.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if errs3 := d.RefreshAllCertsContext(ctx); len(errs3) != 1 || !errors.Is(errs3[0], context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", errs3)
	}

	// Cancel mid-loop after first domain read via custom responder.
	ctx2, cancel2 := context.WithCancel(context.Background())
	var sClientCalls atomic.Int32
	mMid := startMockRemoteHost(t, func(cmd string) (string, uint32) {
		if strings.Contains(cmd, "openssl s_client") {
			if sClientCalls.Add(1) == 1 {
				cancel2()
			}
			return "", 1
		}
		return "", 0
	})
	sMid, err := st.CreateServer(store.Server{
		Name: "r-mid", Host: mMid.host, SSHPort: mMid.port, SSHUser: "root", AuthKind: "agent",
		Project: "pr-mid", RemoteBase: "/opt/frp", Domain: "mid1.example.com", Domain2: "mid2.example.com",
		BindPort: 9030, DashboardPort: 9031, VhostHTTPPort: 9032, FpmuPort: 9033,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = st.UpdateServerStatus(sMid.ID, "ready")
	rcMid, err := ssh.Dial(SSHConfig(sMid))
	if err != nil {
		t.Fatal(err)
	}
	_ = rcMid.WriteFile("/etc/letsencrypt/live/mid1.example.com/cert.pem", cert1PEM, 0o644)
	_ = rcMid.Close()
	if errsMid := d.RefreshAllCertsContext(ctx2); len(errsMid) == 0 || !errors.Is(errsMid[len(errsMid)-1], context.Canceled) {
		t.Fatalf("expected mid-sweep context.Canceled, got %v", errsMid)
	}
}

func TestIssueCertAndIssueCertCloudflareEdgeCases(t *testing.T) {
	st, sealer := makeTestStoreAndSealer(t)
	var certbotInstalled atomic.Bool
	var hasPip atomic.Bool
	var certbotFail atomic.Bool
	var hasPlugin atomic.Bool

	m := startMockRemoteHost(t, func(cmd string) (string, uint32) {
		switch {
		case cmd == "command -v certbot":
			if certbotInstalled.Load() {
				return "/usr/bin/certbot\n", 0
			}
			return "", 0
		case strings.Contains(cmd, "certbot plugins"):
			if hasPlugin.Load() {
				return "1\n", 0
			}
			return "0\n", 0
		case strings.Contains(cmd, "command -v /opt/certbot/bin/pip"):
			if hasPip.Load() {
				return "/opt/certbot/bin/pip\n", 0
			}
			return "", 0
		case strings.HasPrefix(cmd, "certbot "):
			if certbotFail.Load() {
				return strings.Repeat("x", 900) + "CERTBOT_FAIL_TAIL", 1
			}
			return "ok\n", 0
		case strings.Contains(cmd, "openssl s_client"):
			return "", 1
		default:
			return "", 0
		}
	})

	d := &Deployer{Store: st, Sealer: sealer, CFToken: "global-tok"}
	srv, err := st.CreateServer(store.Server{
		Name: "edge1", Host: m.host, SSHPort: m.port, SSHUser: "root", AuthKind: "agent",
		Project: "pe1", RemoteBase: "/opt/frp", Domain: "edge.example.com", CertEmail: "ops@example.com",
		BindPort: 9000, DashboardPort: 9001, VhostHTTPPort: 9002, FpmuPort: 9003,
	})
	if err != nil {
		t.Fatal(err)
	}

	// IssueCert validation errors & missing certbot.
	if _, err := d.IssueCert(store.Server{ID: srv.ID}, false, "admin", nil); err == nil || !strings.Contains(err.Error(), "no domain") {
		t.Fatalf("expected no domain error, got %v", err)
	}
	if _, err := d.IssueCert(store.Server{ID: srv.ID, Domain: "a.com"}, false, "admin", nil); err == nil || !strings.Contains(err.Error(), "no cert email") {
		t.Fatalf("expected no cert email error, got %v", err)
	}
	if _, err := d.IssueCert(srv, false, "admin", nil); err == nil || !strings.Contains(err.Error(), "certbot not installed") {
		t.Fatalf("expected certbot not installed, got %v", err)
	}

	// IssueCert creates nginx.conf when no SSL block exists, passes --staging, and truncates long failure with tail().
	certbotInstalled.Store(true)
	certbotFail.Store(true)
	if _, err := d.IssueCert(srv, true, "admin", nil); err == nil || !strings.Contains(err.Error(), "CERTBOT_FAIL_TAIL") {
		t.Fatalf("expected tailed certbot error, got %v", err)
	}
	certbotFail.Store(false)

	// Verify nginx config & staging flag were used.
	rc, err := ssh.Dial(SSHConfig(srv))
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	if ok, _ := rc.Exists("/etc/nginx/sites-available/edge.example.com.conf"); !ok {
		t.Fatal("expected nginx site config to be written")
	}
	if ok, _ := rc.Exists("/etc/nginx/conf.d/fdm-upgrade.conf"); !ok {
		t.Fatal("expected fdm-upgrade.conf to be written")
	}

	// IssueCertCloudflare validation errors + pip auto-install.
	if _, err := (&Deployer{}).IssueCertCloudflare(srv, "admin", nil); err == nil || !strings.Contains(err.Error(), "no Cloudflare token") {
		t.Fatalf("expected no Cloudflare token, got %v", err)
	}
	if _, err := d.IssueCertCloudflareFor(srv, "edge.example.com", "bad\ntok", "admin", nil); err == nil || !strings.Contains(err.Error(), "control character") {
		t.Fatalf("expected control char error, got %v", err)
	}
	if _, err := d.IssueCertCloudflareFor(srv, "", "tok", "admin", nil); err == nil || !strings.Contains(err.Error(), "needs a domain") {
		t.Fatalf("expected needs a domain error, got %v", err)
	}

	// Missing pip -> error.
	if _, err := d.IssueCertCloudflare(srv, "admin", nil); err == nil || !strings.Contains(err.Error(), "cannot find pip") {
		t.Fatalf("expected cannot find pip error, got %v", err)
	}

	// With pip available + cert seeded -> succeeds via IssueCertCloudflare wrapper.
	hasPip.Store(true)
	_ = rc.WriteFile("/etc/letsencrypt/live/edge.example.com/cert.pem", selfSignedCertPEMWithExpiry(t, "Wildcard CA", 0x44, 90*24*time.Hour), 0o644)
	wcCert, err := d.IssueCertCloudflare(srv, "admin", nil)
	if err != nil || wcCert.Issuer != "Wildcard CA" {
		t.Fatalf("IssueCertCloudflare = (%+v, %v)", wcCert, err)
	}
	if tokIni, err := rc.ReadFile("/etc/letsencrypt/cloudflare-edge.example.com.ini"); err != nil || !strings.Contains(string(tokIni), "global-tok") {
		t.Fatalf("cloudflare ini = (%q, %v)", tokIni, err)
	}
}

func TestPortRoleAndInterestingPorts(t *testing.T) {
	s := store.Server{
		BindPort:              9000,
		DashboardPort:         9001,
		VhostHTTPPort:         9002,
		FpmuPort:              9003,
		BindUDPPort:           9004,
		VhostHTTPSPort:        9005,
		TCPMuxHTTPConnectPort: 9006,
	}
	ports := InterestingPorts(s)
	if len(ports) != 7 {
		t.Fatalf("InterestingPorts len = %d, want 7 (%v)", len(ports), ports)
	}
	baseOnly := InterestingPorts(store.Server{BindPort: 9000, DashboardPort: 9001, VhostHTTPPort: 9002, FpmuPort: 9003})
	if len(baseOnly) != 4 {
		t.Fatalf("base InterestingPorts len = %d, want 4", len(baseOnly))
	}

	roles := map[int]string{
		9000: "bindPort (frpc control)",
		9001: "dashboard",
		9002: "vhostHTTP",
		9003: "fp-multiuser",
		9004: "bindUDP",
		9005: "vhostHTTPS",
		9006: "tcpMux HTTP CONNECT",
		9999: "unknown",
	}
	for port, want := range roles {
		if got := PortRole(s, port); got != want {
			t.Errorf("PortRole(%d) = %q, want %q", port, got, want)
		}
	}
}
