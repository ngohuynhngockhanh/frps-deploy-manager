package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
)

// Session is a persisted login session.
type Session struct {
	Token     string
	Username  string
	CSRF      string
	ExpiresAt int64
}

func hashSessionToken(rawToken string) string {
	sum := sha256.Sum256([]byte(rawToken))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// SaveSession inserts or replaces a session, storing a SHA-256 hash of the
// token and sealing CSRF when a sealer is configured.
func (st *Store) SaveSession(s Session) error {
	csrf, err := st.sealStr(s.CSRF, "sessions.csrf")
	if err != nil {
		return err
	}
	_, err = st.db.Exec(`INSERT INTO sessions(token, username, csrf, expires_at)
		VALUES(?,?,?,?)
		ON CONFLICT(token) DO UPDATE SET expires_at=excluded.expires_at`,
		hashSessionToken(s.Token), s.Username, csrf, s.ExpiresAt)
	return err
}

// GetSession loads a session by raw token. It checks the SHA-256 hashed key
// first, falling back once to a legacy unhashed row and migrating it in-place.
func (st *Store) GetSession(rawToken string) (Session, error) {
	hashed := hashSessionToken(rawToken)
	var s Session
	err := st.db.QueryRow(`SELECT token, username, csrf, expires_at FROM sessions WHERE token = ?`, hashed).
		Scan(&s.Token, &s.Username, &s.CSRF, &s.ExpiresAt)
	if err == nil {
		csrf, err := st.openStr(s.CSRF, "sessions.csrf")
		if err != nil {
			return Session{}, err
		}
		s.Token = rawToken
		s.CSRF = csrf
		return s, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Session{}, err
	}

	// Backward compatibility: check legacy raw token row once and migrate in-place.
	err = st.db.QueryRow(`SELECT token, username, csrf, expires_at FROM sessions WHERE token = ?`, rawToken).
		Scan(&s.Token, &s.Username, &s.CSRF, &s.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrNotFound
	}
	if err != nil {
		return Session{}, err
	}
	csrfPlain, err := st.openStr(s.CSRF, "sessions.csrf")
	if err != nil {
		return Session{}, err
	}
	sealedCSRF, err := st.sealStr(csrfPlain, "sessions.csrf")
	if err != nil {
		return Session{}, err
	}
	if _, err := st.db.Exec(`UPDATE sessions SET token = ?, csrf = ? WHERE token = ?`, hashed, sealedCSRF, rawToken); err != nil {
		return Session{}, err
	}
	s.Token = rawToken
	s.CSRF = csrfPlain
	return s, nil
}

// DeleteSession removes a session (logout), covering both hashed and legacy raw keys.
func (st *Store) DeleteSession(token string) error {
	_, err := st.db.Exec(`DELETE FROM sessions WHERE token IN (?, ?)`, hashSessionToken(token), token)
	return err
}

// DeleteSessionsForUsername invalidates every persisted login for an account.
func (st *Store) DeleteSessionsForUsername(username string) error {
	_, err := st.db.Exec(`DELETE FROM sessions WHERE username = ?`, username)
	return err
}

// DeleteExpiredSessions purges sessions past their expiry.
func (st *Store) DeleteExpiredSessions(now int64) error {
	_, err := st.db.Exec(`DELETE FROM sessions WHERE expires_at < ?`, now)
	return err
}
