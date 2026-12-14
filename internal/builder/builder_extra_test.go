package builder

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func makeDummyDualModule(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/dummy\ngo 1.20\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "go.sum"), []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, spec := range []struct {
		pkg     string
		version string
	}{
		{"cmd/frps", "0.99.0-dummy"},
		{"cmd/fp-multiuser", "0.0.9-dummy"},
	} {
		pdir := filepath.Join(dir, spec.pkg)
		if err := os.MkdirAll(pdir, 0o755); err != nil {
			t.Fatal(err)
		}
		src := "package main\nimport \"fmt\"\nfunc main() { fmt.Println(\"" + spec.version + "\") }\n"
		if err := os.WriteFile(filepath.Join(pdir, "main.go"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Files/dirs that fingerprintSources must ignore (avoid .git here so `go build` doesn't invoke git).
	for _, ignored := range []string{"vendor/x.go", "bin/out", "README.md"} {
		p := filepath.Join(dir, ignored)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("ignored"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func findGoBin(t *testing.T) string {
	t.Helper()
	if p := "/home/ksp/go-sdk/bin/go"; func() bool { _, err := os.Stat(p); return err == nil }() {
		return p
	}
	if p, err := exec.LookPath("go"); err == nil {
		return p
	}
	t.Skip("go toolchain not found")
	return ""
}

func TestDummyModuleBuildCacheHitForceRebuildAndInvalidation(t *testing.T) {
	goBin := findGoBin(t)
	modDir := makeDummyDualModule(t)
	cacheDir := t.TempDir()

	b := &Builder{
		GoBin:      goBin,
		FRPSrcDir:  modDir,
		FpmuSrcDir: modDir,
		CacheDir:   cacheDir,
	}

	frps1, err := b.BuildFrps(false)
	if err != nil {
		t.Fatalf("BuildFrps(false): %v", err)
	}
	if frps1.Version != "0.99.0-dummy" {
		t.Fatalf("frps version = %q, want 0.99.0-dummy", frps1.Version)
	}
	fpmu1, err := b.BuildFpMultiuser(false)
	if err != nil {
		t.Fatalf("BuildFpMultiuser(false): %v", err)
	}
	if fpmu1.Version != "0.0.9-dummy" {
		t.Fatalf("fpmu version = %q, want 0.0.9-dummy", fpmu1.Version)
	}

	// Cache hit must keep the exact same file inode/modtime.
	fi1, err := os.Stat(frps1.Path)
	if err != nil {
		t.Fatal(err)
	}
	frpsHit, err := b.BuildFrps(false)
	if err != nil || frpsHit.Path != frps1.Path {
		t.Fatalf("expected cache hit; got path=%q err=%v", frpsHit.Path, err)
	}
	fiHit, err := os.Stat(frpsHit.Path)
	if err != nil || !fiHit.ModTime().Equal(fi1.ModTime()) {
		t.Fatalf("expected cached file untouched on cache hit")
	}

	// Force rebuild writes a fresh binary at the same hash path.
	frpsForce, err := b.BuildFrps(true)
	if err != nil || frpsForce.Path != frps1.Path {
		t.Fatalf("BuildFrps(true) = (%+v, %v)", frpsForce, err)
	}

	// Changing an ignored file must NOT invalidate cache hash.
	hBefore, err := fingerprintSources(modDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "README.md"), []byte("changed"), 0o644); err != nil {
		t.Fatal(err)
	}
	hAfterIgnored, err := fingerprintSources(modDir)
	if err != nil || hAfterIgnored != hBefore {
		t.Fatalf("ignored file changed hash: %q vs %q (err=%v)", hBefore, hAfterIgnored, err)
	}
	// Separately verify .git directory is skipped by fingerprintSources.
	gitTestDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(gitTestDir, "a.go"), []byte("package a\n"), 0o644)
	hGit1, _ := fingerprintSources(gitTestDir)
	_ = os.MkdirAll(filepath.Join(gitTestDir, ".git"), 0o755)
	_ = os.WriteFile(filepath.Join(gitTestDir, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o644)
	hGit2, _ := fingerprintSources(gitTestDir)
	if hGit1 != hGit2 {
		t.Fatalf(".git changed hash: %q vs %q", hGit1, hGit2)
	}

	// Changing a .go file MUST invalidate cache hash and produce a new artifact path.
	if err := os.WriteFile(filepath.Join(modDir, "cmd/fp-multiuser/main.go"),
		[]byte("package main\nimport \"fmt\"\nfunc main() { fmt.Println(\"0.1.0-dummy\") }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fpmu2, err := b.BuildFpMultiuser(false)
	if err != nil {
		t.Fatalf("BuildFpMultiuser after edit: %v", err)
	}
	if fpmu2.Path == fpmu1.Path || fpmu2.Version != "0.1.0-dummy" {
		t.Fatalf("expected rebuilt artifact at new path, got %+v (old %+v)", fpmu2, fpmu1)
	}
}

func TestColdBuildConcurrentSerializationAndErrors(t *testing.T) {
	srcDir := makeFakeGoSrc(t)
	cacheDir := t.TempDir()
	countFile := filepath.Join(t.TempDir(), "invocations")

	fakeGo := filepath.Join(t.TempDir(), "fake-go.sh")
	script := `#!/bin/sh
echo x >> ` + countFile + `
out=""
while [ $# -gt 0 ]; do
  if [ "$1" = "-o" ]; then
    out="$2"
    shift 2
    continue
  fi
  shift
done
printf '#!/bin/sh\necho 2.0.0\n' > "$out"
`
	if err := os.WriteFile(fakeGo, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	b := &Builder{GoBin: fakeGo, FRPSrcDir: srcDir, FpmuSrcDir: srcDir, CacheDir: cacheDir}

	// Concurrent cold builds with force=false must serialize via mutex so only 1 compiles and others hit cache.
	const n = 6
	var wg sync.WaitGroup
	var errCount atomic.Int32
	paths := make([]string, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			var a Artifact
			var err error
			if idx%2 == 0 {
				a, err = b.BuildFrps(false)
			} else {
				a, err = b.BuildFpMultiuser(false)
			}
			if err != nil {
				errCount.Add(1)
				return
			}
			paths[idx] = a.Path
		}(i)
	}
	wg.Wait()
	if errCount.Load() != 0 {
		t.Fatalf("unexpected concurrent build errors: %d", errCount.Load())
	}
	invBytes, err := os.ReadFile(countFile)
	if err != nil {
		t.Fatal(err)
	}
	if lines := strings.Count(string(invBytes), "\n"); lines != 2 {
		t.Fatalf("expected 2 cold builds (1 frps + 1 fp-multiuser), got %d invocations", lines)
	}

	// Missing source directory returns error.
	bad := &Builder{GoBin: fakeGo, FRPSrcDir: filepath.Join(t.TempDir(), "missing"), CacheDir: t.TempDir()}
	if _, err := bad.BuildFrps(false); err == nil || !strings.Contains(err.Error(), "source dir not found") {
		t.Fatalf("expected source dir not found error, got %v", err)
	}

	// Build failure exits non-zero and cleans up temp file.
	failGo := filepath.Join(t.TempDir(), "fail-go.sh")
	if err := os.WriteFile(failGo, []byte("#!/bin/sh\necho compile error >&2\nexit 2\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	errCache := t.TempDir()
	bf := &Builder{GoBin: failGo, FpmuSrcDir: srcDir, CacheDir: errCache}
	if _, err := bf.BuildFpMultiuser(false); err == nil || !strings.Contains(err.Error(), "compile error") {
		t.Fatalf("expected compile error, got %v", err)
	}
	if entries, _ := os.ReadDir(errCache); len(entries) != 0 {
		t.Fatalf("expected empty cacheDir after build error, got %d files", len(entries))
	}

	// versionOf returns "" when binary exits non-zero or is missing.
	if v := bf.versionOf(failGo); v != "" {
		t.Fatalf("versionOf failing binary = %q, want empty", v)
	}
}
