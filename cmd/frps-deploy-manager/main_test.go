package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/auth"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/config"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/crypto"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/remote"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/store"
)

func TestLoadCloudflareToken(t *testing.T) {
	t.Run("missing returns empty", func(t *testing.T) {
		t.Setenv("FDM_CLOUDFLARE_TOKEN", "")
		dir := t.TempDir()
		cfg := config.Config{DataDir: dir}
		sealer, err := crypto.LoadOrCreateSealer(cfg.MasterKeyPath())
		if err != nil {
			t.Fatalf("sealer: %v", err)
		}
		if got := loadCloudflareToken(cfg, sealer); got != "" {
			t.Fatalf("got %q, want empty", got)
		}
	})

	t.Run("migrates legacy plaintext to sealed enc 0600 and deletes plaintext", func(t *testing.T) {
		t.Setenv("FDM_CLOUDFLARE_TOKEN", "")
		dir := t.TempDir()
		cfg := config.Config{DataDir: dir}
		sealer, err := crypto.LoadOrCreateSealer(cfg.MasterKeyPath())
		if err != nil {
			t.Fatalf("sealer: %v", err)
		}
		if err := os.WriteFile(cfg.CloudflareTokenPath(), []byte("  cf-legacy-tok-123 \n"), 0o600); err != nil {
			t.Fatalf("write legacy token: %v", err)
		}

		got := loadCloudflareToken(cfg, sealer)
		if got != "cf-legacy-tok-123" {
			t.Fatalf("loadCloudflareToken = %q, want cf-legacy-tok-123", got)
		}
		if _, err := os.Stat(cfg.CloudflareTokenPath()); !os.IsNotExist(err) {
			t.Fatalf("expected plaintext token file removed, stat err=%v", err)
		}
		encPath := cfg.CloudflareTokenPath() + ".enc"
		info, err := os.Stat(encPath)
		if err != nil {
			t.Fatalf("stat .enc: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf(".enc mode = %o, want 0600", info.Mode().Perm())
		}

		// Subsequent read uses sealed .enc directly.
		if got2 := loadCloudflareToken(cfg, sealer); got2 != "cf-legacy-tok-123" {
			t.Fatalf("second read = %q, want cf-legacy-tok-123", got2)
		}
	})

	t.Run("env overrides sealed file", func(t *testing.T) {
		dir := t.TempDir()
		cfg := config.Config{DataDir: dir}
		sealer, err := crypto.LoadOrCreateSealer(cfg.MasterKeyPath())
		if err != nil {
			t.Fatalf("sealer: %v", err)
		}
		sealed, err := sealer.Seal([]byte("from-file"))
		if err != nil {
			t.Fatalf("seal: %v", err)
		}
		if err := os.WriteFile(cfg.CloudflareTokenPath()+".enc", sealed, 0o600); err != nil {
			t.Fatalf("write .enc: %v", err)
		}
		t.Setenv("FDM_CLOUDFLARE_TOKEN", "  from-env-override  ")
		if got := loadCloudflareToken(cfg, sealer); got != "from-env-override" {
			t.Fatalf("got %q, want from-env-override", got)
		}
	})
}

func TestCertRefreshLoopAndCleanupLoop(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "loop.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	// Seed a ready server with unreachable SSH port so RefreshAllCertsContext returns a logged error quickly.
	_, err = st.CreateServer(store.Server{
		Name: "s1", Host: "127.0.0.1", SSHPort: 1, SSHUser: "root", AuthKind: "agent",
		Project: "p1", RemoteBase: "/root/frps", Domain: "a.example.com",
		BindPort: 9000, DashboardPort: 9001, VhostHTTPPort: 9002, FpmuPort: 9003,
		Status: "ready",
	})
	if err != nil {
		t.Fatalf("create server: %v", err)
	}

	// 1) certRefreshLoop cancels cleanly during initial 30s delay.
	ctx1, cancel1 := context.WithCancel(context.Background())
	done1 := make(chan struct{})
	go func() {
		certRefreshLoop(ctx1, &remote.Deployer{Store: st})
		close(done1)
	}()
	cancel1()
	select {
	case <-done1:
	case <-time.After(2 * time.Second):
		t.Fatal("certRefreshLoop did not exit on cancel")
	}

	// 2) certRefreshLoopWithTiming ticks and exits cleanly on cancel.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel2()
	certRefreshLoopWithTiming(ctx2, &remote.Deployer{Store: st}, 5*time.Millisecond, 20*time.Millisecond)

	// 3) cleanupLoop purges expired sessions and exits cleanly on cancel.
	if err := st.SaveSession(store.Session{
		Token:     "expired-tok",
		Username:  "admin",
		CSRF:      "csrf",
		ExpiresAt: time.Now().Add(-time.Hour).Unix(),
	}); err != nil {
		t.Fatalf("save expired session: %v", err)
	}
	authMgr := auth.NewManager(st)
	ctx3, cancel3 := context.WithCancel(context.Background())
	done3 := make(chan struct{})
	go func() {
		cleanupLoopWithInterval(ctx3, st, authMgr, 10*time.Millisecond)
		close(done3)
	}()
	time.Sleep(35 * time.Millisecond)
	cancel3()
	select {
	case <-done3:
	case <-time.After(2 * time.Second):
		t.Fatal("cleanupLoop did not exit on cancel")
	}
	if _, err := st.GetSession("expired-tok"); err == nil {
		t.Fatal("expected expired session to be purged by cleanupLoop")
	}
}

func freeLocalAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen free port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestRunContextServesHealthzAndLoginAndShutsDownCleanly(t *testing.T) {
	t.Setenv("FDM_CLOUDFLARE_TOKEN", "")
	addr := freeLocalAddr(t)
	cfg := config.Config{
		BindAddr:             addr,
		DataDir:              t.TempDir(),
		AdminInitialPassword: "TestBootstrapPassword123!",
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- runContext(ctx, cfg)
	}()

	baseURL := "http://" + addr
	hc := &http.Client{Timeout: 2 * time.Second}
	var healthy bool
	for i := 0; i < 40; i++ {
		resp, err := hc.Get(baseURL + "/healthz")
		if err == nil {
			var body map[string]string
			_ = json.NewDecoder(resp.Body).Decode(&body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK && body["status"] == "ok" {
				healthy = true
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !healthy {
		cancel()
		t.Fatalf("server on %s did not become healthy; run err=%v", addr, <-errCh)
	}

	loginResp, err := hc.Get(baseURL + "/login")
	if err != nil {
		cancel()
		t.Fatalf("GET /login: %v", err)
	}
	_ = loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("GET /login = %d, want 200", loginResp.StatusCode)
	}
	if csp := loginResp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") {
		cancel()
		t.Fatalf("missing strict CSP on /login: %q", csp)
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("runContext shutdown error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runContext did not shut down within 5s")
	}
}

func TestRunContextErrorPaths(t *testing.T) {
	t.Run("invalid data dir", func(t *testing.T) {
		f := filepath.Join(t.TempDir(), "not-a-dir")
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		err := runContext(context.Background(), config.Config{
			BindAddr: "127.0.0.1:0",
			DataDir:  f,
		})
		if err == nil || !strings.Contains(err.Error(), "create data dir") {
			t.Fatalf("expected create data dir error, got %v", err)
		}
	})

	t.Run("invalid bind addr", func(t *testing.T) {
		err := runContext(context.Background(), config.Config{
			BindAddr:             fmt.Sprintf("127.0.0.1:%d", 999999),
			DataDir:              t.TempDir(),
			AdminInitialPassword: "TestBootstrapPassword123!",
		})
		if err == nil || !strings.Contains(err.Error(), "listen") {
			t.Fatalf("expected listen error, got %v", err)
		}
	})
}
