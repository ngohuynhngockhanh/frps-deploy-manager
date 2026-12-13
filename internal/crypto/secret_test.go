package crypto

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestSealerRoundTrip(t *testing.T) {
	key := filepath.Join(t.TempDir(), "master.key")
	s, err := LoadOrCreateSealer(key)
	if err != nil {
		t.Fatalf("create sealer: %v", err)
	}
	plain := []byte("secret123")
	blob, err := s.Seal(plain)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if bytes.Contains(blob, plain) {
		t.Fatal("ciphertext should not contain plaintext")
	}
	got, err := s.Open(blob)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("open: got=%q err=%v", got, err)
	}

	// A sealer reloaded from the same key file decrypts prior blobs.
	s2, err := LoadOrCreateSealer(key)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	got2, err := s2.Open(blob)
	if err != nil || !bytes.Equal(got2, plain) {
		t.Fatalf("reopen with reloaded key: got=%q err=%v", got2, err)
	}
}

func TestOpenRejectsShortBlob(t *testing.T) {
	s, _ := LoadOrCreateSealer(filepath.Join(t.TempDir(), "k"))
	if _, err := s.Open([]byte("x")); err == nil {
		t.Fatal("expected error on short blob")
	}
}

func TestSealerWithAAD(t *testing.T) {
	s, err := LoadOrCreateSealer(filepath.Join(t.TempDir(), "master.key"))
	if err != nil {
		t.Fatalf("create sealer: %v", err)
	}
	plain := []byte("top-secret-token")
	aad := []byte("servers.cf_token")

	blob, err := s.SealWithAAD(plain, aad)
	if err != nil {
		t.Fatalf("SealWithAAD: %v", err)
	}
	got, err := s.OpenWithAAD(blob, aad)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("OpenWithAAD: got=%q err=%v", got, err)
	}
	if _, err := s.OpenWithAAD(blob, []byte("servers.cf_token2")); err == nil {
		t.Fatal("expected OpenWithAAD to fail with wrong AAD")
	}
	if _, err := s.Open(blob); err == nil {
		t.Fatal("expected legacy Open(nil AAD) to fail on AAD-bound blob")
	}
}

func TestMasterKeyPermissionsEnforced(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "master.key")
	if err := os.WriteFile(keyPath, bytes.Repeat([]byte{0x42}, 32), 0o644); err != nil {
		t.Fatalf("write key: %v", err)
	}
	if _, err := LoadOrCreateSealer(keyPath); err != nil {
		t.Fatalf("LoadOrCreateSealer: %v", err)
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("master.key mode = %o, want 0600", perm)
	}

	newKeyPath := filepath.Join(dir, "sub", "new.key")
	if _, err := LoadOrCreateSealer(newKeyPath); err != nil {
		t.Fatalf("create new key: %v", err)
	}
	info, err = os.Stat(newKeyPath)
	if err != nil {
		t.Fatalf("stat new key: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("new key mode = %o, want 0600", perm)
	}
}
