package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseTokensFromFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tokens.txt")
	content := `
# leading comment
   # indented comment with = sign

alice=secret1
  bob = secret2==
malformed_line_without_equals
=missing_user
missing_token=
# trailing=ignored
charlie=tok3` + "\r\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := ParseTokensFromFile(path)
	if err != nil {
		t.Fatalf("ParseTokensFromFile: %v", err)
	}
	want := map[string]string{
		"alice":   "secret1",
		"bob":     "secret2==",
		"charlie": "tok3",
	}
	if len(got) != len(want) {
		t.Fatalf("len = %d, want %d: %+v", len(got), len(want), got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("got[%q] = %q, want %q", k, got[k], v)
		}
	}
}

func TestParseTokensFromFileMissing(t *testing.T) {
	if _, err := ParseTokensFromFile(filepath.Join(t.TempDir(), "missing.txt")); err == nil {
		t.Fatal("expected error for missing token file")
	}
}

func resetRootCmdState(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		showVersion = false
		bindAddr = "127.0.0.1:7200"
		tokenFile = "./tokens"
		rootCmd.SetArgs(nil)
	})
}

func TestRootCmdVersionAndExecute(t *testing.T) {
	resetRootCmdState(t)
	rootCmd.SetArgs([]string{"--version"})
	Execute()
}

func TestRootCmdMissingTokenFileAndBadBindAddr(t *testing.T) {
	resetRootCmdState(t)
	missing := filepath.Join(t.TempDir(), "no-such-tokens.txt")
	rootCmd.SetArgs([]string{"--token_file", missing})
	if err := rootCmd.Execute(); err == nil {
		t.Fatal("expected error for missing token file")
	}

	valid := filepath.Join(t.TempDir(), "tokens.txt")
	if err := os.WriteFile(valid, []byte("alice=tok1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	showVersion = false
	rootCmd.SetArgs([]string{"--token_file", valid, "--bind_addr", "127.0.0.1:-1"})
	if err := rootCmd.Execute(); err == nil {
		t.Fatal("expected listen error for invalid port")
	}
}
