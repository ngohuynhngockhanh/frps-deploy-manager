package builder

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// newTestBuilder wires the builder to the real local sources, skipping the test
// when the toolchain or sources are unavailable.
func newTestBuilder(t *testing.T) *Builder {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping cross-compile build in -short mode")
	}
	home, _ := os.UserHomeDir()
	goBin := filepath.Join(home, "go-sdk", "bin", "go")
	if _, err := os.Stat(goBin); err != nil {
		t.Skipf("go toolchain not found at %s", goBin)
	}
	frp := filepath.Join(home, "ksp-frp")
	if _, err := os.Stat(frp); err != nil {
		t.Skipf("frp source not found at %s", frp)
	}
	// Package CWD is internal/builder; repo root is two levels up.
	fpmu := filepath.Join("..", "..", "third_party", "fp-multiuser")
	return &Builder{GoBin: goBin, FRPSrcDir: frp, FpmuSrcDir: fpmu, CacheDir: t.TempDir()}
}

func TestBuildFrps(t *testing.T) {
	b := newTestBuilder(t)
	a, err := b.BuildFrps(false)
	if err != nil {
		t.Fatalf("build frps: %v", err)
	}
	if a.Version != "0.54.0" {
		t.Errorf("frps version = %q, want 0.54.0", a.Version)
	}
	if _, err := os.Stat(a.Path); err != nil {
		t.Errorf("artifact missing: %v", err)
	}
	// Second call should hit the cache and return the same path.
	a2, err := b.BuildFrps(false)
	if err != nil || a2.Path != a.Path {
		t.Errorf("expected cache hit; got path=%q err=%v", a2.Path, err)
	}
}

func TestBuildFpMultiuser(t *testing.T) {
	b := newTestBuilder(t)
	a, err := b.BuildFpMultiuser(false)
	if err != nil {
		t.Fatalf("build fp-multiuser: %v", err)
	}
	if a.Version != "0.0.2" {
		t.Errorf("fp-multiuser version = %q, want 0.0.2", a.Version)
	}
}

func makeFakeGoSrc(t *testing.T) string {
	t.Helper()
	srcDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module example.com/testbin\ngo 1.20\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte("package main\nfunc main(){}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return srcDir
}

func TestBuilderConcurrencyAndTempCleanup(t *testing.T) {
	srcDir := makeFakeGoSrc(t)
	cacheDir := t.TempDir()

	// Mock GoBin script that writes a shell script to -o path and sleeps briefly
	// to expose any unsynchronized concurrent builds.
	fakeGo := filepath.Join(t.TempDir(), "fake-go.sh")
	script := `#!/bin/sh
out=""
while [ $# -gt 0 ]; do
  if [ "$1" = "-o" ]; then
    out="$2"
    shift 2
    continue
  fi
  shift
done
sleep 0.05
printf '#!/bin/sh\necho 1.2.3\n' > "$out"
`
	if err := os.WriteFile(fakeGo, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	b := &Builder{GoBin: fakeGo, FRPSrcDir: srcDir, CacheDir: cacheDir}
	const workers = 4
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	arts := make(chan Artifact, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a, err := b.BuildFrps(true)
			if err != nil {
				errs <- err
				return
			}
			arts <- a
		}()
	}
	wg.Wait()
	close(errs)
	close(arts)
	for err := range errs {
		t.Fatalf("concurrent BuildFrps failed: %v", err)
	}
	for a := range arts {
		fi, err := os.Stat(a.Path)
		if err != nil {
			t.Fatalf("stat artifact: %v", err)
		}
		if fi.Mode().Perm() != 0o755 {
			t.Fatalf("artifact mode = %o, want 0755", fi.Mode().Perm())
		}
		if a.Version != "1.2.3" {
			t.Fatalf("artifact version = %q, want 1.2.3", a.Version)
		}
	}

	entries, _ := os.ReadDir(cacheDir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".building") {
			t.Fatalf("leftover temp file in cacheDir: %s", e.Name())
		}
	}
}

func TestBuilderTimeoutAndFailureCleanup(t *testing.T) {
	srcDir := makeFakeGoSrc(t)
	cacheDir := t.TempDir()

	hangGo := filepath.Join(t.TempDir(), "hang-go.sh")
	if err := os.WriteFile(hangGo, []byte("#!/bin/sh\nexec sleep 5\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	b := &Builder{
		GoBin:        hangGo,
		FRPSrcDir:    srcDir,
		CacheDir:     cacheDir,
		BuildTimeout: 100 * time.Millisecond,
	}
	if _, err := b.BuildFrps(false); err == nil {
		t.Fatal("expected timeout error")
	}

	entries, _ := os.ReadDir(cacheDir)
	if len(entries) != 0 {
		t.Fatalf("expected cacheDir empty after failed build, found %d files", len(entries))
	}
}
