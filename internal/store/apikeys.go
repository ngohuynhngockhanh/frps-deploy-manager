package store

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// APIKeyPrefix identifies frps-deploy-manager bearer API keys.
const APIKeyPrefix = "fdm_ak_"

const apiKeySecretBytes = 24 // 48 hex chars (192-bit entropy)

var reAPIKeyName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// APIKey is a persisted administrative API key (metadata only; raw secret is
// never stored and is only returned once on creation).
type APIKey struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	KeyPrefix  string `json:"keyPrefix"`
	UserID     int64  `json:"userId"`
	CreatedAt  int64  `json:"createdAt"`
	LastUsedAt int64  `json:"lastUsedAt"`
}

// HashAPIKey returns the canonical SHA-256 digest stored in api_keys.key_hash.
func HashAPIKey(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ValidAPIKeyName reports whether name is a safe 1..64 char API key identifier.
func ValidAPIKeyName(name string) bool {
	return reAPIKeyName.MatchString(strings.TrimSpace(name))
}

// CreateAPIKey mints a new Admin API key bound to userID. The raw token is
// returned once and only its SHA-256 hash is persisted.
func (st *Store) CreateAPIKey(name string, userID int64) (APIKey, string, error) {
	name = strings.TrimSpace(name)
	if !ValidAPIKeyName(name) {
		return APIKey{}, "", fmt.Errorf("invalid API key name: must match [A-Za-z0-9._-]{1,64}")
	}
	u, err := st.GetAppUser(userID)
	if err != nil {
		return APIKey{}, "", err
	}
	if u.Role != RoleAdmin {
		return APIKey{}, "", fmt.Errorf("API keys require an admin user")
	}

	b := make([]byte, apiKeySecretBytes)
	if _, err := rand.Read(b); err != nil {
		return APIKey{}, "", fmt.Errorf("generate API key: %w", err)
	}
	rawKey := APIKeyPrefix + hex.EncodeToString(b)
	prefix := rawKey[:15]
	keyHash := HashAPIKey(rawKey)
	now := time.Now().Unix()

	res, err := st.db.Exec(
		`INSERT INTO api_keys(name, key_prefix, key_hash, user_id, created_at, last_used_at) VALUES(?,?,?,?,?,0)`,
		name, prefix, keyHash, userID, now,
	)
	if err != nil {
		return APIKey{}, "", err
	}
	id, _ := res.LastInsertId()
	return APIKey{
		ID:        id,
		Name:      name,
		KeyPrefix: prefix,
		UserID:    userID,
		CreatedAt: now,
	}, rawKey, nil
}

// ListAPIKeys returns all persisted API keys ordered newest-first.
func (st *Store) ListAPIKeys() ([]APIKey, error) {
	rows, err := st.db.Query(
		`SELECT id, name, key_prefix, user_id, created_at, last_used_at FROM api_keys ORDER BY created_at DESC, id DESC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []APIKey
	for rows.Next() {
		var k APIKey
		if err := rows.Scan(&k.ID, &k.Name, &k.KeyPrefix, &k.UserID, &k.CreatedAt, &k.LastUsedAt); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// GetAPIKeyByRaw resolves a raw API key, verifying format, SHA-256 digest in
// constant time, and that the bound user is still an active admin.
func (st *Store) GetAPIKeyByRaw(rawKey string) (APIKey, AppUser, error) {
	if !strings.HasPrefix(rawKey, APIKeyPrefix) || len(rawKey) != len(APIKeyPrefix)+apiKeySecretBytes*2 {
		return APIKey{}, AppUser{}, ErrNotFound
	}
	wantHash := HashAPIKey(rawKey)

	var k APIKey
	var storedHash string
	var u AppUser
	var mc int
	err := st.db.QueryRow(
		`SELECT k.id, k.name, k.key_prefix, k.key_hash, k.user_id, k.created_at, k.last_used_at,
		        u.id, u.username, u.pw_hash, u.role, u.must_change_password, u.created_at
		 FROM api_keys k
		 JOIN app_users u ON u.id = k.user_id
		 WHERE k.key_hash = ?`,
		wantHash,
	).Scan(
		&k.ID, &k.Name, &k.KeyPrefix, &storedHash, &k.UserID, &k.CreatedAt, &k.LastUsedAt,
		&u.ID, &u.Username, &u.PwHash, &u.Role, &mc, &u.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return APIKey{}, AppUser{}, ErrNotFound
	}
	if err != nil {
		return APIKey{}, AppUser{}, err
	}
	u.MustChangePassword = mc != 0
	if subtle.ConstantTimeCompare([]byte(storedHash), []byte(wantHash)) != 1 || u.Role != RoleAdmin {
		return APIKey{}, AppUser{}, ErrNotFound
	}
	return k, u, nil
}

// TouchAPIKeyLastUsed records the most recent usage timestamp of an API key.
func (st *Store) TouchAPIKeyLastUsed(id int64, nowUnix int64) error {
	_, err := st.db.Exec(`UPDATE api_keys SET last_used_at = ? WHERE id = ?`, nowUnix, id)
	return err
}

// DeleteAPIKey removes an API key by ID.
func (st *Store) DeleteAPIKey(id int64) error {
	res, err := st.db.Exec(`DELETE FROM api_keys WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteAPIKeyByName removes an API key by name.
func (st *Store) DeleteAPIKeyByName(name string) error {
	res, err := st.db.Exec(`DELETE FROM api_keys WHERE name = ?`, strings.TrimSpace(name))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
