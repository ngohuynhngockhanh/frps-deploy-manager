// Command frps-deploy-manager is a local admin tool to deploy and manage frps
// (frp server) instances on remote VPS hosts over SSH, from the operator's
// workstation. It listens only on loopback (127.0.0.1:2050) behind a login.
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/auth"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/builder"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/config"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/crypto"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/httpapi"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/remote"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/store"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/web"
)

// version is stamped at build time via -ldflags "-X main.version=...".
var version = "dev"

type cliOpts struct {
	mintAPIKey         string
	listAPIKeys        bool
	revokeAPIKey       string
	resetAdminPassword bool
}

func main() {
	var (
		showVersion bool
		addr        string
		opts        cliOpts
	)
	flag.BoolVar(&showVersion, "version", false, "print version and exit")
	flag.StringVar(&addr, "addr", "", "local bind address (loopback); overrides FDM_ADDR")
	flag.StringVar(&opts.mintAPIKey, "mint-api-key", "", "create a named Admin API key, print raw key to stdout, and exit")
	flag.BoolVar(&opts.listAPIKeys, "list-api-keys", false, "list configured Admin API keys and exit")
	flag.StringVar(&opts.revokeAPIKey, "revoke-api-key", "", "revoke an Admin API key by ID or name and exit")
	flag.BoolVar(&opts.resetAdminPassword, "reset-admin-password", false, "reset admin UI password (from FDM_NEW_ADMIN_PASSWORD or random) and exit")
	flag.Parse()

	if showVersion {
		fmt.Printf("frps-deploy-manager %s\n", version)
		return
	}

	cfg := config.Default()
	if addr != "" {
		cfg.BindAddr = addr
	}

	handled, err := runAdminCLI(cfg, opts, os.Stdout, os.Stderr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fatal:", err)
		os.Exit(1)
	}
	if handled {
		return
	}

	if err := run(cfg); err != nil {
		fmt.Fprintln(os.Stderr, "fatal:", err)
		os.Exit(1)
	}
}

func runAdminCLI(cfg config.Config, opts cliOpts, stdout, stderr io.Writer) (bool, error) {
	actions := 0
	if strings.TrimSpace(opts.mintAPIKey) != "" {
		actions++
	}
	if opts.listAPIKeys {
		actions++
	}
	if strings.TrimSpace(opts.revokeAPIKey) != "" {
		actions++
	}
	if opts.resetAdminPassword {
		actions++
	}
	if actions == 0 {
		return false, nil
	}
	if actions > 1 {
		return true, errors.New("specify at most one admin CLI action")
	}

	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return true, fmt.Errorf("create data dir: %w", err)
	}
	st, err := store.Open(cfg.DBPath())
	if err != nil {
		return true, fmt.Errorf("open store: %w", err)
	}
	defer st.Close()

	switch {
	case strings.TrimSpace(opts.mintAPIKey) != "":
		admin, err := st.GetAdminUser()
		if err != nil {
			return true, fmt.Errorf("lookup admin user: %w", err)
		}
		ak, rawKey, err := st.CreateAPIKey(opts.mintAPIKey, admin.ID)
		if err != nil {
			return true, fmt.Errorf("mint API key: %w", err)
		}
		fmt.Fprintln(stdout, rawKey)
		fmt.Fprintf(stderr, "minted API key id=%d name=%q prefix=%s\n", ak.ID, ak.Name, ak.KeyPrefix)
		return true, nil

	case opts.listAPIKeys:
		keys, err := st.ListAPIKeys()
		if err != nil {
			return true, fmt.Errorf("list API keys: %w", err)
		}
		fmt.Fprintln(stdout, "ID\tNAME\tPREFIX\tCREATED_AT\tLAST_USED_AT")
		for _, k := range keys {
			fmt.Fprintf(stdout, "%d\t%s\t%s\t%d\t%d\n", k.ID, k.Name, k.KeyPrefix, k.CreatedAt, k.LastUsedAt)
		}
		return true, nil

	case strings.TrimSpace(opts.revokeAPIKey) != "":
		ref := strings.TrimSpace(opts.revokeAPIKey)
		if id, err := strconv.ParseInt(ref, 10, 64); err == nil && id > 0 {
			if err := st.DeleteAPIKey(id); err != nil {
				return true, fmt.Errorf("revoke API key %q: %w", ref, err)
			}
		} else if err := st.DeleteAPIKeyByName(ref); err != nil {
			return true, fmt.Errorf("revoke API key %q: %w", ref, err)
		}
		fmt.Fprintf(stderr, "revoked API key %q\n", ref)
		return true, nil

	case opts.resetAdminPassword:
		admin, err := st.GetAdminUser()
		if err != nil {
			return true, fmt.Errorf("lookup admin user: %w", err)
		}
		pw := os.Getenv("FDM_NEW_ADMIN_PASSWORD")
		generated := false
		if pw == "" {
			b := make([]byte, 15)
			if _, err := rand.Read(b); err != nil {
				return true, fmt.Errorf("generate password: %w", err)
			}
			pw = base64.RawURLEncoding.EncodeToString(b)
			generated = true
		} else if len(pw) < 8 {
			return true, errors.New("FDM_NEW_ADMIN_PASSWORD must be at least 8 characters")
		}
		hash, err := crypto.HashPassword(pw)
		if err != nil {
			return true, fmt.Errorf("hash password: %w", err)
		}
		if err := st.SetAppUserPassword(admin.ID, hash); err != nil {
			return true, fmt.Errorf("update admin password: %w", err)
		}
		_ = st.DeleteSessionsForUsername(admin.Username)
		if generated {
			fmt.Fprintln(stdout, pw)
		}
		fmt.Fprintf(stderr, "reset password for %q (cleared active sessions)\n", admin.Username)
		return true, nil
	}

	return true, nil
}

func run(cfg config.Config) error {
	// Graceful shutdown on SIGINT/SIGTERM.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return runContext(ctx, cfg)
}

func runContext(ctx context.Context, cfg config.Config) error {
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}

	st, err := store.Open(cfg.DBPath())
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer st.Close()

	authMgr := auth.NewManager(st)
	if err := authMgr.SeedAdmin("admin", cfg.AdminInitialPassword); err != nil {
		return fmt.Errorf("seed admin: %w", err)
	}

	sealer, err := crypto.LoadOrCreateSealer(cfg.MasterKeyPath())
	if err != nil {
		return fmt.Errorf("init sealer: %w", err)
	}
	st.SetSealer(sealer) // encrypt dashboard passwords at rest
	bld := &builder.Builder{
		GoBin: cfg.GoBin, FRPSrcDir: cfg.FRPSrcDir,
		FpmuSrcDir: cfg.FpmuSrcDir, CacheDir: cfg.BuildCacheDir(),
	}
	deployer := &remote.Deployer{Store: st, Builder: bld, Sealer: sealer, CFToken: loadCloudflareToken(cfg, sealer)}

	renderer, err := web.NewRenderer()
	if err != nil {
		return fmt.Errorf("parse templates: %w", err)
	}

	deps := httpapi.Deps{
		Render: renderer, Store: st, Auth: authMgr,
		Deployer: deployer, Sealer: sealer,
	}
	handler := httpapi.NewRouter(deps)

	// Security: this tool holds SSH-root over managed VPS. Warn if it listens on
	// anything but loopback (must then be a trusted/VPN network, never internet).
	if !strings.HasPrefix(cfg.BindAddr, "127.0.0.1") && !strings.HasPrefix(cfg.BindAddr, "localhost") {
		log.Printf("SECURITY WARNING: listening on %s (non-loopback) over plain HTTP. "+
			"Keep this on a trusted/VPN network + firewall; NEVER expose to the internet.", cfg.BindAddr)
	}

	ln, err := net.Listen("tcp", cfg.BindAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", cfg.BindAddr, err)
	}

	srv := &http.Server{
		Addr:              cfg.BindAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	loopCtx, cancelLoops := context.WithCancel(ctx)
	var bgWG sync.WaitGroup
	defer func() {
		cancelLoops()
		bgWG.Wait()
	}()

	// Background certificate-expiry refresh (every 12h, after a short delay) and
	// periodic session / deploy-event / rate-limit cleanup (every 30m).
	bgWG.Add(2)
	go func() {
		defer bgWG.Done()
		certRefreshLoop(loopCtx, deployer)
	}()
	go func() {
		defer bgWG.Done()
		cleanupLoop(loopCtx, st, authMgr)
	}()

	errCh := make(chan error, 1)
	go func() {
		log.Printf("frps-deploy-manager %s listening on http://%s", version, ln.Addr().String())
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		return fmt.Errorf("http server: %w", err)
	case <-ctx.Done():
		log.Println("shutting down…")
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(shutCtx)
	}
}

// loadCloudflareToken returns the Cloudflare API token, encrypting a legacy
// plaintext token file to <path>.enc (sealed at rest) on first run. Env
// FDM_CLOUDFLARE_TOKEN takes precedence.
func loadCloudflareToken(cfg config.Config, sealer *crypto.Sealer) string {
	if v := strings.TrimSpace(os.Getenv("FDM_CLOUDFLARE_TOKEN")); v != "" {
		return v
	}
	enc := cfg.CloudflareTokenPath() + ".enc"
	if b, err := os.ReadFile(enc); err == nil {
		if pt, err := sealer.Open(b); err == nil {
			return strings.TrimSpace(string(pt))
		}
	}
	// Migrate legacy plaintext token -> sealed, then remove the plaintext.
	if b, err := os.ReadFile(cfg.CloudflareTokenPath()); err == nil {
		tok := strings.TrimSpace(string(b))
		if sealed, err := sealer.Seal([]byte(tok)); err == nil {
			if os.WriteFile(enc, sealed, 0o600) == nil {
				_ = os.Remove(cfg.CloudflareTokenPath())
				log.Println("cloudflare token: migrated to encrypted-at-rest (data/cloudflare.token.enc)")
			}
		}
		return tok
	}
	return ""
}

// certRefreshLoop periodically re-reads certificate expiry for all deployed
// servers so the dashboard "days remaining" badges stay current.
func certRefreshLoop(ctx context.Context, deployer *remote.Deployer) {
	certRefreshLoopWithTiming(ctx, deployer, 30*time.Second, 12*time.Hour)
}

func certRefreshLoopWithTiming(ctx context.Context, deployer *remote.Deployer, initialDelay, interval time.Duration) {
	timer := time.NewTimer(initialDelay)
	select {
	case <-timer.C:
	case <-ctx.Done():
		timer.Stop()
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		for _, err := range deployer.RefreshAllCertsContext(ctx) {
			log.Printf("cert refresh: %v", err)
		}
		select {
		case <-ticker.C:
		case <-ctx.Done():
			return
		}
	}
}

// cleanupLoop periodically purges expired sessions, old deploy audit events,
// and stale auth rate-limit buckets.
func cleanupLoop(ctx context.Context, st *store.Store, authMgr *auth.Manager) {
	cleanupLoopWithInterval(ctx, st, authMgr, 30*time.Minute)
}

func cleanupLoopWithInterval(ctx context.Context, st *store.Store, authMgr *auth.Manager, interval time.Duration) {
	run := func() {
		now := time.Now()
		if st != nil {
			if err := st.DeleteExpiredSessions(now.Unix()); err != nil {
				log.Printf("session cleanup: %v", err)
			}
			if err := st.PruneDeployEvents(200); err != nil {
				log.Printf("deploy events prune: %v", err)
			}
		}
		if authMgr != nil {
			authMgr.SweepExpired(now)
		}
	}
	run()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			run()
		case <-ctx.Done():
			return
		}
	}
}
