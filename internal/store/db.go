// Package store is the SQLite-backed persistence layer and the source of truth
// for servers, frp users, certs and secrets. Remote config is rendered from it.
package store

import (
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"

	_ "modernc.org/sqlite" // pure-Go driver, registers "sqlite"
)

var b64 = base64.StdEncoding

// Sealer encrypts/decrypts small secrets at rest (implemented by crypto.Sealer).
type Sealer interface {
	Seal([]byte) ([]byte, error)
	Open([]byte) ([]byte, error)
}

// AADSealer is an optional extension of Sealer that binds ciphertexts to
// additional authenticated data (e.g. table/column context).
type AADSealer interface {
	SealWithAAD(plaintext, aad []byte) ([]byte, error)
	OpenWithAAD(blob, aad []byte) ([]byte, error)
}

// Store wraps the database handle and exposes typed CRUD methods.
type Store struct {
	db     *sql.DB
	sealer Sealer
}

// SetSealer enables encryption-at-rest for stored secrets (dashboard passwords).
func (st *Store) SetSealer(s Sealer) { st.sealer = s }

// sealStr seals a non-empty value when a sealer is configured. When the sealer
// supports AAD it writes "enc2:"+base64(...) bound to aad; otherwise "enc:".
// It fails closed on encryption errors and never returns plaintext on error.
func (st *Store) sealStr(val, aad string) (string, error) {
	if st.sealer == nil || val == "" {
		return val, nil
	}
	if as, ok := st.sealer.(AADSealer); ok {
		b, err := as.SealWithAAD([]byte(val), []byte(aad))
		if err != nil {
			return "", fmt.Errorf("seal %s: %w", aad, err)
		}
		return "enc2:" + b64.EncodeToString(b), nil
	}
	b, err := st.sealer.Seal([]byte(val))
	if err != nil {
		return "", fmt.Errorf("seal %s: %w", aad, err)
	}
	return "enc:" + b64.EncodeToString(b), nil
}

// openStr reverses sealStr. "enc2:" blobs are authenticated against aad, legacy
// "enc:" blobs are opened with nil AAD, and non-prefixed strings pass through.
// Fails closed on decode/GCM errors or missing sealer for prefixed blobs.
func (st *Store) openStr(val, aad string) (string, error) {
	if strings.HasPrefix(val, "enc2:") {
		if st.sealer == nil {
			return "", fmt.Errorf("open %s: sealer not configured", aad)
		}
		as, ok := st.sealer.(AADSealer)
		if !ok {
			return "", fmt.Errorf("open %s: sealer does not support AAD", aad)
		}
		raw, err := b64.DecodeString(val[len("enc2:"):])
		if err != nil {
			return "", fmt.Errorf("decode %s: %w", aad, err)
		}
		pt, err := as.OpenWithAAD(raw, []byte(aad))
		if err != nil {
			return "", fmt.Errorf("open %s: %w", aad, err)
		}
		return string(pt), nil
	}
	if strings.HasPrefix(val, "enc:") {
		if st.sealer == nil {
			return "", fmt.Errorf("open %s: sealer not configured", aad)
		}
		raw, err := b64.DecodeString(val[len("enc:"):])
		if err != nil {
			return "", fmt.Errorf("decode %s: %w", aad, err)
		}
		pt, err := st.sealer.Open(raw)
		if err != nil {
			return "", fmt.Errorf("open %s: %w", aad, err)
		}
		return string(pt), nil
	}
	return val, nil
}

// Open opens (creating if needed) the SQLite database at path with WAL,
// foreign keys and a busy timeout, then applies migrations.
func Open(path string) (*Store, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)", path)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open db: %w", err)
	}
	// SQLite serializes writers; a single connection sidesteps "database is
	// locked" for this single-operator tool at negligible cost.
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping db: %w", err)
	}
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	_, _ = db.Exec("PRAGMA wal_checkpoint(PASSIVE)")
	if err := chmodDBFiles(path); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("chmod db files: %w", err)
	}
	return s, nil
}

func chmodDBFiles(path string) error {
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		info, err := os.Stat(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if info.Mode().IsRegular() && info.Mode().Perm() != 0o600 {
			if err := os.Chmod(p, 0o600); err != nil {
				return err
			}
		}
	}
	return nil
}

// DB exposes the raw handle for packages that need it (e.g. sessions).
func (s *Store) DB() *sql.DB { return s.db }

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }
