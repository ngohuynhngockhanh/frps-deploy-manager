package ssh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pkg/sftp"
	xssh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func TestShellQuote(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", "''"},
		{"simple", "'simple'"},
		{"with spaces", "'with spaces'"},
		{"it's", `'it'\''s'`},
		{"$(rm -rf /);`id`|\n", "'$(rm -rf /);`id`|\n'"},
	}
	for _, tc := range cases {
		if got := ShellQuote(tc.in); got != tc.want {
			t.Errorf("ShellQuote(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestDialInvalidPinnedHostKey(t *testing.T) {
	_, err := Dial(Config{
		Host:          "127.0.0.1",
		Port:          22,
		User:          "root",
		PinnedHostKey: "not-a-valid-key",
	})
	if err == nil || !strings.Contains(err.Error(), "invalid pinned host key") {
		t.Fatalf("expected invalid pinned host key error, got %v", err)
	}
}

func generateTestKeyPair(t *testing.T) (xssh.Signer, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	signer, err := xssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	authLine := strings.TrimSpace(string(xssh.MarshalAuthorizedKey(signer.PublicKey())))
	return signer, authLine
}

type testSSHServer struct {
	addr        string
	host        string
	port        int
	hostKeyLine string
	sftpRoot    string
	execHandler func(cmd string, ch xssh.Channel, reqs <-chan *xssh.Request)
	closeFn     func()
}

func startTestSSHServer(t *testing.T, execHandler func(cmd string, ch xssh.Channel, reqs <-chan *xssh.Request)) *testSSHServer {
	t.Helper()
	hostSigner, hostKeyLine := generateTestKeyPair(t)
	sftpRoot := t.TempDir()

	cfg := &xssh.ServerConfig{
		NoClientAuth: true, // simplifies test handshake while still exercising host key + authMethods
		PublicKeyCallback: func(_ xssh.ConnMetadata, _ xssh.PublicKey) (*xssh.Permissions, error) {
			return &xssh.Permissions{}, nil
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
					go handleSession(ch, sreqs, sftpRoot, execHandler)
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
		execHandler: execHandler,
		closeFn: func() {
			_ = ln.Close()
			wg.Wait()
		},
	}
	t.Cleanup(ts.closeFn)
	return ts
}

func handleSession(ch xssh.Channel, reqs <-chan *xssh.Request, sftpRoot string, execHandler func(cmd string, ch xssh.Channel, reqs <-chan *xssh.Request)) {
	defer ch.Close()
	for req := range reqs {
		switch req.Type {
		case "exec":
			if len(req.Payload) < 4 {
				_ = req.Reply(false, nil)
				return
			}
			n := binary.BigEndian.Uint32(req.Payload[:4])
			cmd := string(req.Payload[4 : 4+n])
			_ = req.Reply(true, nil)
			if execHandler != nil {
				execHandler(cmd, ch, reqs)
			}
			return
		case "subsystem":
			if len(req.Payload) >= 4 {
				n := binary.BigEndian.Uint32(req.Payload[:4])
				sub := string(req.Payload[4 : 4+n])
				if sub == "sftp" {
					_ = req.Reply(true, nil)
					srv, err := sftp.NewServer(ch, sftp.WithServerWorkingDirectory(sftpRoot))
					if err == nil {
						_ = srv.Serve()
						_ = srv.Close()
					}
					return
				}
			}
			_ = req.Reply(false, nil)
			return
		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

func sendExitStatus(ch xssh.Channel, code uint32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], code)
	_, _ = ch.SendRequest("exit-status", false, b[:])
}

func TestDialAgentSocketClosedOnCloseAndFailure(t *testing.T) {
	sockDir := t.TempDir()
	sockPath := filepath.Join(sockDir, "agent.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	kr := agent.NewKeyring()
	if err := kr.Add(agent.AddedKey{PrivateKey: priv}); err != nil {
		t.Fatalf("keyring add: %v", err)
	}

	closedCh := make(chan struct{}, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				_ = agent.ServeAgent(kr, conn)
				_ = conn.Close()
				closedCh <- struct{}{}
			}(c)
		}
	}()

	t.Setenv("SSH_AUTH_SOCK", sockPath)

	// 1) Successful dial + Close() must close the agent socket.
	srv := startTestSSHServer(t, nil)
	c, err := Dial(Config{
		Host: srv.host,
		Port: srv.port,
		User: "root",
	})
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	if !c.PinnedOnDial || c.SeenHostKey != srv.hostKeyLine {
		t.Fatalf("unexpected TOFU state: pinned=%v seen=%q", c.PinnedOnDial, c.SeenHostKey)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	select {
	case <-closedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("agent socket was not closed on Client.Close()")
	}

	// 2) Dial failure (mismatched pinned key) must also close the agent socket.
	_, otherLine := generateTestKeyPair(t)
	_, err = Dial(Config{
		Host:          srv.host,
		Port:          srv.port,
		User:          "root",
		PinnedHostKey: otherLine,
	})
	if err == nil {
		t.Fatal("expected host key mismatch error")
	}
	select {
	case <-closedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("agent socket leaked on Dial failure")
	}
}

func TestDialWithPinnedHostKey(t *testing.T) {
	sockDir := t.TempDir()
	sockPath := filepath.Join(sockDir, "agent.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	kr := agent.NewKeyring()
	_ = kr.Add(agent.AddedKey{PrivateKey: priv})
	go func() {
		for {
			c, err := ln.Accept()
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

	srv := startTestSSHServer(t, nil)
	c, err := Dial(Config{
		Host:          srv.host,
		Port:          srv.port,
		User:          "root",
		PinnedHostKey: srv.hostKeyLine + " root@test",
	})
	if err != nil {
		t.Fatalf("Dial with pinned key failed: %v", err)
	}
	defer c.Close()
	if c.PinnedOnDial {
		t.Fatal("expected PinnedOnDial=false when PinnedHostKey was supplied")
	}
}

func dialLocalTestClient(t *testing.T, srv *testSSHServer) *Client {
	t.Helper()
	sockDir := t.TempDir()
	sockPath := filepath.Join(sockDir, "agent.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	kr := agent.NewKeyring()
	_ = kr.Add(agent.AddedKey{PrivateKey: priv})
	go func() {
		for {
			c, err := ln.Accept()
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
	c, err := Dial(Config{Host: srv.host, Port: srv.port, User: "root", PinnedHostKey: srv.hostKeyLine})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestRunContextTimeoutAndOutputCap(t *testing.T) {
	srv := startTestSSHServer(t, func(cmd string, ch xssh.Channel, reqs <-chan *xssh.Request) {
		switch cmd {
		case "hang":
			// Wait until client closes the session channel.
			for range reqs {
			}
		case "flood":
			chunk := bytes.Repeat([]byte("A"), 64*1024)
			errChunk := bytes.Repeat([]byte("E"), 64*1024)
			for i := 0; i < 32; i++ {
				_, _ = ch.Write(chunk)
				_, _ = ch.Stderr().Write(errChunk)
			}
			sendExitStatus(ch, 0)
		default:
			_, _ = ch.Write([]byte("ok\n"))
			sendExitStatus(ch, 0)
		}
	})
	c := dialLocalTestClient(t, srv)

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	_, err := c.RunContext(ctx, "hang")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}

	res, err := c.Run("flood")
	if err != nil {
		t.Fatalf("flood Run failed: %v", err)
	}
	if len(res.Stdout) != maxOutputBytes {
		t.Fatalf("stdout len = %d, want %d", len(res.Stdout), maxOutputBytes)
	}
	if len(res.Stderr) != maxOutputBytes {
		t.Fatalf("stderr len = %d, want %d", len(res.Stderr), maxOutputBytes)
	}
}

func TestWriteFileAndUploadFileAtomic(t *testing.T) {
	srv := startTestSSHServer(t, nil)
	c := dialLocalTestClient(t, srv)

	target := filepath.Join(srv.sftpRoot, "conf", "secret.txt")
	if err := c.WriteFile(target, []byte("secret-v1"), 0o600); err != nil {
		t.Fatalf("WriteFile v1: %v", err)
	}
	fi, err := os.Stat(target)
	if err != nil {
		t.Fatalf("stat target: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o, want 0600", fi.Mode().Perm())
	}

	// Overwrite with different mode and verify atomic replacement + no leftover tmp files.
	if err := c.WriteFile(target, []byte("secret-v2"), 0o640); err != nil {
		t.Fatalf("WriteFile v2: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "secret-v2" {
		t.Fatalf("read back = %q err=%v, want secret-v2", got, err)
	}
	fi, _ = os.Stat(target)
	if fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode = %o, want 0640", fi.Mode().Perm())
	}

	// UploadFile over existing file.
	localSrc := filepath.Join(t.TempDir(), "bin")
	if err := os.WriteFile(localSrc, []byte("binary-payload"), 0o644); err != nil {
		t.Fatalf("write local src: %v", err)
	}
	remoteBin := filepath.Join(srv.sftpRoot, "bin", "frps")
	if err := c.WriteFile(remoteBin, []byte("old-binary"), 0o755); err != nil {
		t.Fatalf("seed remoteBin: %v", err)
	}
	if err := c.UploadFile(localSrc, remoteBin, 0o755); err != nil {
		t.Fatalf("UploadFile: %v", err)
	}
	gotBin, _ := os.ReadFile(remoteBin)
	if string(gotBin) != "binary-payload" {
		t.Fatalf("remoteBin = %q, want binary-payload", gotBin)
	}

	// Ensure no .tmp.* files left behind in conf or bin.
	for _, dir := range []string{filepath.Join(srv.sftpRoot, "conf"), filepath.Join(srv.sftpRoot, "bin")} {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if strings.Contains(e.Name(), ".tmp.") {
				t.Fatalf("leftover temp file in %s: %s", dir, e.Name())
			}
		}
	}
}

func TestHostKeyAlgorithmsForRSAAndEd25519(t *testing.T) {
	_, edLine := generateTestKeyPair(t)
	edPK, _, _, _, err := xssh.ParseAuthorizedKey([]byte(edLine))
	if err != nil {
		t.Fatal(err)
	}
	edAlgs := hostKeyAlgorithmsFor(edPK)
	if len(edAlgs) != 1 || edAlgs[0] != xssh.KeyAlgoED25519 {
		t.Fatalf("ed25519 algs = %v, want [%s]", edAlgs, xssh.KeyAlgoED25519)
	}

	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaSigner, err := xssh.NewSignerFromKey(rsaPriv)
	if err != nil {
		t.Fatal(err)
	}
	rsaAlgs := hostKeyAlgorithmsFor(rsaSigner.PublicKey())
	wantRSA := []string{xssh.KeyAlgoRSASHA512, xssh.KeyAlgoRSASHA256, xssh.KeyAlgoRSA}
	if len(rsaAlgs) != len(wantRSA) {
		t.Fatalf("rsa algs = %v, want %v", rsaAlgs, wantRSA)
	}
	for i := range wantRSA {
		if rsaAlgs[i] != wantRSA[i] {
			t.Fatalf("rsa algs[%d] = %q, want %q", i, rsaAlgs[i], wantRSA[i])
		}
	}
}

func TestDialPinnedRSASHA2HostKey(t *testing.T) {
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rawSigner, err := xssh.NewSignerFromKey(rsaPriv)
	if err != nil {
		t.Fatal(err)
	}
	// Restrict host key algorithm to SHA-2 RSA only (matching modern OpenSSH).
	sha2Signer, err := xssh.NewSignerWithAlgorithms(rawSigner.(xssh.AlgorithmSigner), []string{
		xssh.KeyAlgoRSASHA512,
		xssh.KeyAlgoRSASHA256,
	})
	if err != nil {
		t.Fatal(err)
	}
	rsaHostKeyLine := strings.TrimSpace(string(xssh.MarshalAuthorizedKey(rawSigner.PublicKey())))

	cfg := &xssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(sha2Signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sc, _, reqs, err := xssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				defer sc.Close()
				xssh.DiscardRequests(reqs)
			}(nc)
		}
	}()

	// Fake agent so authMethods succeeds.
	sockPath := filepath.Join(t.TempDir(), "agent.sock")
	aln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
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

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port int
	_, _ = fmt.Sscanf(portStr, "%d", &port)

	c, err := Dial(Config{
		Host:          host,
		Port:          port,
		User:          "root",
		AuthKind:      "agent",
		PinnedHostKey: rsaHostKeyLine,
	})
	if err != nil {
		t.Fatalf("Dial against SHA-2 RSA server failed: %v", err)
	}
	_ = c.Close()

	// Mismatched RSA pinned key must still fail.
	otherRSA, _ := rsa.GenerateKey(rand.Reader, 2048)
	otherSigner, _ := xssh.NewSignerFromKey(otherRSA)
	otherLine := strings.TrimSpace(string(xssh.MarshalAuthorizedKey(otherSigner.PublicKey())))
	if _, err := Dial(Config{
		Host:          host,
		Port:          port,
		User:          "root",
		AuthKind:      "agent",
		PinnedHostKey: otherLine,
	}); err == nil || !strings.Contains(err.Error(), "host key mismatch") {
		t.Fatalf("expected host key mismatch error, got %v", err)
	}
}
