package ssh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"
	xssh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func writeEd25519PrivateKeyPEM(t *testing.T, path string, priv ed25519.PrivateKey) {
	t.Helper()
	block, err := xssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatalf("MarshalPrivateKey: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
}

func startStrictAuthSSHServer(t *testing.T, allowedPub xssh.PublicKey) *testSSHServer {
	t.Helper()
	hostSigner, hostKeyLine := generateTestKeyPair(t)
	sftpRoot := t.TempDir()

	cfg := &xssh.ServerConfig{
		PublicKeyCallback: func(_ xssh.ConnMetadata, key xssh.PublicKey) (*xssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), allowedPub.Marshal()) {
				return &xssh.Permissions{}, nil
			}
			return nil, errors.New("unauthorized public key")
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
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
					go handleSession(ch, sreqs, sftpRoot, nil)
				}
			}(nc)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port int
	_, _ = fmt.Sscanf(portStr, "%d", &port)
	ts := &testSSHServer{
		addr:        ln.Addr().String(),
		host:        host,
		port:        port,
		hostKeyLine: hostKeyLine,
		sftpRoot:    sftpRoot,
		closeFn: func() {
			_ = ln.Close()
			wg.Wait()
		},
	}
	t.Cleanup(ts.closeFn)
	return ts
}

func TestDialKeyPathExpandHomeDefaultIdentityAndErrors(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := xssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	srv := startStrictAuthSSHServer(t, signer.PublicKey())

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("SSH_AUTH_SOCK", "")

	// No default identity and no agent -> error.
	if _, err := Dial(Config{Host: srv.host, Port: srv.port, User: "root", AuthKind: "agent"}); err == nil ||
		!strings.Contains(err.Error(), "no ssh-agent") {
		t.Fatalf("expected no ssh-agent error, got %v", err)
	}

	// Unknown auth kind (including key_blob).
	if _, err := Dial(Config{Host: srv.host, Port: srv.port, User: "root", AuthKind: "key_blob"}); err == nil ||
		!strings.Contains(err.Error(), "unknown auth kind") {
		t.Fatalf("expected unknown auth kind error, got %v", err)
	}

	// Missing key_path and unparseable key_path.
	if _, err := Dial(Config{Host: srv.host, Port: srv.port, User: "root", AuthKind: "key_path", KeyRef: "~/missing_key"}); err == nil ||
		!strings.Contains(err.Error(), "read key") {
		t.Fatalf("expected read key error, got %v", err)
	}
	badKeyPath := filepath.Join(home, "bad_key")
	if err := os.WriteFile(badKeyPath, []byte("not-a-private-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Dial(Config{Host: srv.host, Port: srv.port, User: "root", AuthKind: "key_path", KeyRef: badKeyPath}); err == nil ||
		!strings.Contains(err.Error(), "parse key") {
		t.Fatalf("expected parse key error, got %v", err)
	}

	// Valid key_path using ~/... expandHome.
	relKey := filepath.Join(home, ".ssh", "custom_ed25519")
	writeEd25519PrivateKeyPEM(t, relKey, priv)
	c, err := Dial(Config{
		Host:     srv.host,
		Port:     srv.port,
		User:     "root",
		AuthKind: "key_path",
		KeyRef:   "~/.ssh/custom_ed25519",
	})
	if err != nil {
		t.Fatalf("Dial key_path ~/...: %v", err)
	}
	if !c.PinnedOnDial || c.Fingerprint() == "" || !strings.HasPrefix(c.Fingerprint(), "SHA256:") {
		t.Fatalf("unexpected TOFU / Fingerprint: pinned=%v fp=%q", c.PinnedOnDial, c.Fingerprint())
	}
	_ = c.Close()

	// Empty Client Fingerprint() returns "".
	if fp := (&Client{}).Fingerprint(); fp != "" {
		t.Fatalf("empty Client.Fingerprint() = %q, want empty", fp)
	}

	// Default identity fallback (~/.ssh/id_ed25519), skipping invalid ~/.ssh/id_rsa.
	if err := os.WriteFile(filepath.Join(home, ".ssh", "id_rsa"), []byte("corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeEd25519PrivateKeyPEM(t, filepath.Join(home, ".ssh", "id_ed25519"), priv)
	c2, err := Dial(Config{
		Host:          srv.host,
		Port:          srv.port,
		User:          "root",
		PinnedHostKey: srv.hostKeyLine,
	})
	if err != nil {
		t.Fatalf("Dial default identity fallback: %v", err)
	}
	_ = c2.Close()

	// Verify agentConn closes on TCP dial failure too.
	sockPath := filepath.Join(t.TempDir(), "agent.sock")
	aln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer aln.Close()
	kr := agent.NewKeyring()
	_ = kr.Add(agent.AddedKey{PrivateKey: priv})
	closedCh := make(chan struct{}, 2)
	go func() {
		for {
			conn, err := aln.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				_ = agent.ServeAgent(kr, nc)
				_ = nc.Close()
				closedCh <- struct{}{}
			}(conn)
		}
	}()
	t.Setenv("SSH_AUTH_SOCK", sockPath)
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, deadPortStr, _ := net.SplitHostPort(deadLn.Addr().String())
	var deadPort int
	_, _ = fmt.Sscanf(deadPortStr, "%d", &deadPort)
	_ = deadLn.Close()
	if _, err := Dial(Config{Host: "127.0.0.1", Port: deadPort, User: "root", AuthKind: "agent", Timeout: 500 * time.Millisecond}); err == nil {
		t.Fatal("expected dial error on closed port")
	}
	select {
	case <-closedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("agentConn was not closed on dial TCP error")
	}
}

func TestMustRunOutRunContextAndGather(t *testing.T) {
	var failAll atomic.Bool
	srv := startTestSSHServer(t, func(cmd string, ch xssh.Channel, _ <-chan *xssh.Request) {
		if failAll.Load() {
			sendExitStatus(ch, 1)
			return
		}
		switch {
		case cmd == "ok-cmd":
			_, _ = ch.Write([]byte("  hello world \n"))
			sendExitStatus(ch, 0)
		case cmd == "fail-cmd":
			_, _ = ch.Write([]byte("partial-out"))
			_, _ = ch.Stderr().Write([]byte("boom stderr\n"))
			sendExitStatus(ch, 42)
		case cmd == "uname -s -r -m":
			_, _ = ch.Write([]byte("Linux 6.8.0-45-generic x86_64\n"))
			sendExitStatus(ch, 0)
		case cmd == "command -v nginx":
			_, _ = ch.Write([]byte("/usr/sbin/nginx\n"))
			sendExitStatus(ch, 0)
		case cmd == "command -v certbot":
			_, _ = ch.Write([]byte("/usr/bin/certbot\n"))
			sendExitStatus(ch, 0)
		case cmd == "command -v systemctl":
			_, _ = ch.Write([]byte("/bin/systemctl\n"))
			sendExitStatus(ch, 0)
		case cmd == "nginx -v 2>&1":
			_, _ = ch.Write([]byte("nginx version: nginx/1.24.0\n"))
			sendExitStatus(ch, 0)
		case cmd == "certbot --version 2>&1":
			_, _ = ch.Write([]byte("certbot 2.9.0\n"))
			sendExitStatus(ch, 0)
		case strings.Contains(cmd, "ss -ltnH"):
			_, _ = ch.Write([]byte(
				"short line\n" +
					"LISTEN 0 128 0.0.0.0:9000 0.0.0.0:*\n" +
					"LISTEN 0 128 [::]:9001 [::]:*\n" +
					"LISTEN 0 128 127.0.0.1:22 0.0.0.0:*\n",
			))
			sendExitStatus(ch, 0)
		default:
			sendExitStatus(ch, 0)
		}
	})
	c := dialLocalTestClient(t, srv)

	// nil context accepted by RunContext.
	res, err := c.RunContext(nil, "ok-cmd")
	if err != nil || res.Exit != 0 || res.Stdout != "  hello world \n" {
		t.Fatalf("RunContext(nil) = (%+v, %v)", res, err)
	}

	// Pre-canceled context returns immediately.
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.RunContext(canceled, "ok-cmd"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// Out trims whitespace and ignores exit code.
	if got := c.Out("ok-cmd"); got != "hello world" {
		t.Fatalf("Out(ok-cmd) = %q, want %q", got, "hello world")
	}
	if got := c.Out("fail-cmd"); got != "partial-out" {
		t.Fatalf("Out(fail-cmd) = %q, want %q", got, "partial-out")
	}

	// MustRun exit 0 vs non-zero.
	out, err := c.MustRun("ok-cmd")
	if err != nil || out != "  hello world \n" {
		t.Fatalf("MustRun(ok-cmd) = (%q, %v)", out, err)
	}
	out, err = c.MustRun("fail-cmd")
	if err == nil || !strings.Contains(err.Error(), "exit 42") || !strings.Contains(err.Error(), "boom stderr") || out != "partial-out" {
		t.Fatalf("MustRun(fail-cmd) = (%q, %v)", out, err)
	}

	// Gather full host facts + active ports.
	facts, err := c.Gather([]int{9000, 9001, 9002})
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	if facts.Uname != "Linux 6.8.0-45-generic x86_64" || facts.Arch != "x86_64" {
		t.Fatalf("unexpected uname/arch: %+v", facts)
	}
	if !facts.HasNginx || !facts.HasCertbot || !facts.HasSystemd {
		t.Fatalf("expected nginx/certbot/systemd true: %+v", facts)
	}
	if facts.NginxVer != "nginx version: nginx/1.24.0" || facts.CertbotVer != "certbot 2.9.0" {
		t.Fatalf("unexpected versions: %+v", facts)
	}
	if len(facts.PortsInUse) != 2 || facts.PortsInUse[9000] == "" || facts.PortsInUse[9001] == "" {
		t.Fatalf("unexpected PortsInUse: %+v", facts.PortsInUse)
	}

	// Gather when uname is empty and session still works vs closed SSH connection.
	failAll.Store(true)
	factsEmpty, err := c.Gather([]int{9000})
	if err != nil || factsEmpty.Uname != "" || factsEmpty.HasNginx {
		t.Fatalf("expected empty facts without error when SSH ok, got (%+v, %v)", factsEmpty, err)
	}

	// Gather on closed client returns remote exec failed.
	_ = c.Close()
	if _, err := c.MustRun("ok-cmd"); err == nil {
		t.Fatal("expected error on MustRun after Close")
	}
	if _, err := c.Gather([]int{9000}); err == nil || !strings.Contains(err.Error(), "remote exec failed") {
		t.Fatalf("expected remote exec failed on closed client, got %v", err)
	}
}

type recordingSFTPHandler struct {
	base             sftp.Handlers
	mu               sync.Mutex
	ops              []string
	posixUnsupported bool
	failRename       bool
	failChmodOnMode  os.FileMode
}

func (h *recordingSFTPHandler) record(op string) {
	h.mu.Lock()
	h.ops = append(h.ops, op)
	h.mu.Unlock()
}

func (h *recordingSFTPHandler) snapshotOps() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]string, len(h.ops))
	copy(out, h.ops)
	return out
}

type recordingWriterAt struct {
	inner    io.WriterAt
	path     string
	rec      *recordingSFTPHandler
	recorded bool
}

func (w *recordingWriterAt) WriteAt(p []byte, off int64) (int, error) {
	if !w.recorded {
		w.recorded = true
		w.rec.record("writeat:" + w.path)
	}
	return w.inner.WriteAt(p, off)
}

func (h *recordingSFTPHandler) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	h.record("open-write:" + r.Filepath)
	wa, err := h.base.FilePut.Filewrite(r)
	if err != nil {
		return nil, err
	}
	return &recordingWriterAt{inner: wa, path: r.Filepath, rec: h}, nil
}

func (h *recordingSFTPHandler) Filecmd(r *sftp.Request) error {
	switch r.Method {
	case "Setstat":
		attrs := r.Attributes()
		mode := attrs.FileMode().Perm()
		h.record(fmt.Sprintf("chmod:%s:%04o", r.Filepath, mode))
		if h.failChmodOnMode != 0 && mode == h.failChmodOnMode {
			return errors.New("injected chmod failure")
		}
	case "Rename":
		h.record("rename:" + r.Filepath + "->" + r.Target)
		if h.failRename {
			return errors.New("injected rename failure")
		}
	case "Remove":
		h.record("remove:" + r.Filepath)
	default:
		h.record(r.Method + ":" + r.Filepath)
	}
	return h.base.FileCmd.Filecmd(r)
}

func (h *recordingSFTPHandler) PosixRename(r *sftp.Request) error {
	h.record("posix-rename:" + r.Filepath + "->" + r.Target)
	if h.posixUnsupported {
		return sftp.ErrSSHFxOpUnsupported
	}
	if h.failRename {
		return errors.New("injected posix-rename failure")
	}
	if pr, ok := h.base.FileCmd.(sftp.PosixRenameFileCmder); ok {
		return pr.PosixRename(r)
	}
	// Fallback via standard Rename on InMemHandler.
	r2 := &sftp.Request{
		Method:   "Rename",
		Filepath: r.Filepath,
		Target:   r.Target,
	}
	return h.base.FileCmd.Filecmd(r2)
}

func startCustomSFTPServer(t *testing.T, handler *recordingSFTPHandler) *testSSHServer {
	t.Helper()
	hostSigner, hostKeyLine := generateTestKeyPair(t)
	cfg := &xssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	handlers := sftp.Handlers{
		FileGet:  handler.base.FileGet,
		FilePut:  handler,
		FileCmd:  handler,
		FileList: handler.base.FileList,
	}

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
							if req.Type == "subsystem" && len(req.Payload) >= 4 {
								n := binary.BigEndian.Uint32(req.Payload[:4])
								if string(req.Payload[4:4+n]) == "sftp" {
									_ = req.Reply(true, nil)
									srv := sftp.NewRequestServer(ch, handlers)
									_ = srv.Serve()
									_ = srv.Close()
									return
								}
							}
							if req.WantReply {
								_ = req.Reply(false, nil)
							}
						}
					}(ch, sreqs)
				}
			}(nc)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port int
	_, _ = fmt.Sscanf(portStr, "%d", &port)
	ts := &testSSHServer{
		addr:        ln.Addr().String(),
		host:        host,
		port:        port,
		hostKeyLine: hostKeyLine,
		closeFn: func() {
			_ = ln.Close()
			wg.Wait()
		},
	}
	t.Cleanup(ts.closeFn)
	return ts
}

func TestSFTPOpsMkdirReadExistsRenameFallbackAndCleanup(t *testing.T) {
	rec := &recordingSFTPHandler{base: sftp.InMemHandler(), posixUnsupported: true}
	srv := startCustomSFTPServer(t, rec)
	c := dialLocalTestClient(t, srv)

	// MkdirAll + Exists + ReadFile (missing & present).
	if err := c.MkdirAll("/opt/frp/conf"); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	ok, err := c.Exists("/opt/frp/conf/missing.txt")
	if err != nil || ok {
		t.Fatalf("Exists(missing) = (%v, %v), want (false, nil)", ok, err)
	}
	if _, err := c.ReadFile("/opt/frp/conf/missing.txt"); err == nil {
		t.Fatal("expected error reading missing file")
	}

	// WriteFile with PosixRename returning ErrSSHFxOpUnsupported -> falls back to Rename,
	// and verify 0600 chmod occurs BEFORE write and 0644 chmod occurs AFTER write.
	target := "/opt/frp/conf/app.conf"
	if err := c.WriteFile(target, []byte("config-v1"), 0o644); err != nil {
		t.Fatalf("WriteFile fallback: %v", err)
	}
	ok, err = c.Exists(target)
	if err != nil || !ok {
		t.Fatalf("Exists(target) = (%v, %v), want (true, nil)", ok, err)
	}
	got, err := c.ReadFile(target)
	if err != nil || string(got) != "config-v1" {
		t.Fatalf("ReadFile = (%q, %v)", got, err)
	}

	ops := rec.snapshotOps()
	idxOpen, idxChmod600, idxWriteAt, idxChmod644, idxPosix, idxRename := -1, -1, -1, -1, -1, -1
	for i, op := range ops {
		switch {
		case strings.HasPrefix(op, "open-write:/opt/frp/conf/app.conf.tmp."):
			idxOpen = i
		case strings.HasPrefix(op, "chmod:/opt/frp/conf/app.conf.tmp.") && strings.HasSuffix(op, ":0600"):
			idxChmod600 = i
		case strings.HasPrefix(op, "writeat:/opt/frp/conf/app.conf.tmp."):
			idxWriteAt = i
		case strings.HasPrefix(op, "chmod:/opt/frp/conf/app.conf.tmp.") && strings.HasSuffix(op, ":0644"):
			idxChmod644 = i
		case strings.HasPrefix(op, "posix-rename:"):
			idxPosix = i
		case strings.HasPrefix(op, "rename:"):
			idxRename = i
		}
	}
	if !(0 <= idxOpen && idxOpen < idxChmod600 && idxChmod600 < idxWriteAt && idxWriteAt < idxChmod644 && idxChmod644 < idxPosix && idxPosix < idxRename) {
		t.Fatalf("unexpected WriteFile operation order: %v", ops)
	}

	// WriteFile failure cleans up temp file.
	rec.failChmodOnMode = 0o755
	if err := c.WriteFile("/opt/frp/conf/fail.sh", []byte("echo hi"), 0o755); err == nil {
		t.Fatal("expected WriteFile chmod failure")
	}
	rec.failChmodOnMode = 0
	foundRemove := false
	for _, op := range rec.snapshotOps() {
		if strings.HasPrefix(op, "remove:/opt/frp/conf/fail.sh.tmp.") {
			foundRemove = true
			break
		}
	}
	if !foundRemove {
		t.Fatalf("expected temp file cleanup on WriteFile failure; ops=%v", rec.snapshotOps())
	}

	// UploadFile missing local file returns error.
	if err := c.UploadFile(filepath.Join(t.TempDir(), "nope"), "/opt/frp/bin/frps", 0o755); err == nil {
		t.Fatal("expected error for missing local file")
	}

	// UploadFile atomic overwrite failure preserves existing target binary!
	if err := c.WriteFile("/opt/frp/bin/frps", []byte("good-old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	localNew := filepath.Join(t.TempDir(), "frps-new")
	if err := os.WriteFile(localNew, []byte("broken-new-binary"), 0o644); err != nil {
		t.Fatal(err)
	}
	rec.posixUnsupported = false
	rec.failRename = true
	if err := c.UploadFile(localNew, "/opt/frp/bin/frps", 0o755); err == nil {
		t.Fatal("expected UploadFile error when rename fails")
	}
	rec.failRename = false
	preserved, err := c.ReadFile("/opt/frp/bin/frps")
	if err != nil || string(preserved) != "good-old-binary" {
		t.Fatalf("existing target binary was NOT preserved on failed upload: got=%q err=%v", preserved, err)
	}
	foundBinRemove := false
	for _, op := range rec.snapshotOps() {
		if strings.HasPrefix(op, "remove:/opt/frp/bin/frps.tmp.") {
			foundBinRemove = true
			break
		}
	}
	if !foundBinRemove {
		t.Fatalf("expected temp cleanup after failed UploadFile; ops=%v", rec.snapshotOps())
	}
}
