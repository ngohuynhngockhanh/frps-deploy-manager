package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultAndEnvOverrides(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("UserHomeDir: %v", err)
	}

	// Ensure all FDM_* env vars are cleared so defaults are verified.
	for _, k := range []string{
		"FDM_ADDR",
		"FDM_DATA_DIR",
		"FDM_FRP_SRC",
		"FDM_FPMU_SRC",
		"FDM_GO_BIN",
		"FDM_ADMIN_INITIAL_PASSWORD",
		"FDM_CLOUDFLARE_TOKEN",
	} {
		t.Setenv(k, "")
	}

	def := Default()
	if def.BindAddr != "127.0.0.1:2050" {
		t.Errorf("default BindAddr = %q, want 127.0.0.1:2050", def.BindAddr)
	}
	if def.DataDir != "data" {
		t.Errorf("default DataDir = %q, want data", def.DataDir)
	}
	if def.FRPSrcDir != filepath.Join(home, "ksp-frp") {
		t.Errorf("default FRPSrcDir = %q, want %q", def.FRPSrcDir, filepath.Join(home, "ksp-frp"))
	}
	if def.FpmuSrcDir != "third_party/fp-multiuser" {
		t.Errorf("default FpmuSrcDir = %q, want third_party/fp-multiuser", def.FpmuSrcDir)
	}
	if def.GoBin != filepath.Join(home, "go-sdk", "bin", "go") {
		t.Errorf("default GoBin = %q, want %q", def.GoBin, filepath.Join(home, "go-sdk", "bin", "go"))
	}
	if def.AdminInitialPassword != "" {
		t.Errorf("default AdminInitialPassword = %q, want empty string", def.AdminInitialPassword)
	}

	// Env overrides.
	t.Setenv("FDM_ADDR", "0.0.0.0:9090")
	t.Setenv("FDM_DATA_DIR", "/var/lib/fdm")
	t.Setenv("FDM_FRP_SRC", "/opt/frp")
	t.Setenv("FDM_FPMU_SRC", "/opt/fpmu")
	t.Setenv("FDM_GO_BIN", "/usr/local/go/bin/go")
	t.Setenv("FDM_ADMIN_INITIAL_PASSWORD", "init-pass-123")

	ov := Default()
	if ov.BindAddr != "0.0.0.0:9090" {
		t.Errorf("override BindAddr = %q", ov.BindAddr)
	}
	if ov.DataDir != "/var/lib/fdm" {
		t.Errorf("override DataDir = %q", ov.DataDir)
	}
	if ov.FRPSrcDir != "/opt/frp" {
		t.Errorf("override FRPSrcDir = %q", ov.FRPSrcDir)
	}
	if ov.FpmuSrcDir != "/opt/fpmu" {
		t.Errorf("override FpmuSrcDir = %q", ov.FpmuSrcDir)
	}
	if ov.GoBin != "/usr/local/go/bin/go" {
		t.Errorf("override GoBin = %q", ov.GoBin)
	}
	if ov.AdminInitialPassword != "init-pass-123" {
		t.Errorf("override AdminInitialPassword = %q", ov.AdminInitialPassword)
	}
}

func TestConfigPaths(t *testing.T) {
	c := Config{DataDir: "/srv/fdm-data"}
	if got, want := c.DBPath(), filepath.Join("/srv/fdm-data", "app.db"); got != want {
		t.Errorf("DBPath() = %q, want %q", got, want)
	}
	if got, want := c.MasterKeyPath(), filepath.Join("/srv/fdm-data", "master.key"); got != want {
		t.Errorf("MasterKeyPath() = %q, want %q", got, want)
	}
	if got, want := c.BuildCacheDir(), filepath.Join("/srv/fdm-data", "build-cache"); got != want {
		t.Errorf("BuildCacheDir() = %q, want %q", got, want)
	}
	if got, want := c.CloudflareTokenPath(), filepath.Join("/srv/fdm-data", "cloudflare.token"); got != want {
		t.Errorf("CloudflareTokenPath() = %q, want %q", got, want)
	}
}

func TestCloudflareTokenPrecedenceAndMissing(t *testing.T) {
	dir := t.TempDir()
	c := Config{DataDir: dir}

	// Missing file and empty env -> "".
	t.Setenv("FDM_CLOUDFLARE_TOKEN", "")
	if got := c.CloudflareToken(); got != "" {
		t.Fatalf("CloudflareToken with missing file = %q, want empty", got)
	}

	// File present, env unset -> reads and trims file.
	if err := os.WriteFile(c.CloudflareTokenPath(), []byte("  file-cf-token\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}
	if got := c.CloudflareToken(); got != "file-cf-token" {
		t.Fatalf("CloudflareToken from file = %q, want %q", got, "file-cf-token")
	}

	// Env takes precedence over file and trims whitespace.
	t.Setenv("FDM_CLOUDFLARE_TOKEN", "  env-cf-token \t\n")
	if got := c.CloudflareToken(); got != "env-cf-token" {
		t.Fatalf("CloudflareToken env precedence = %q, want %q", got, "env-cf-token")
	}
}
