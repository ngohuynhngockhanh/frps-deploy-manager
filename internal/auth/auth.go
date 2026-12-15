// Package auth provides local UI authentication: argon2id password checks,
// in-memory sessions, CSRF tokens and simple login rate limiting. The tool is
// single-operator and loopback-only, so an in-memory session store is fine.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/crypto"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/store"
)

const (
	// CookieName is the session cookie.
	CookieName = "fdm_session"
	// sessionTTL is the sliding session lifetime (persisted, survives restart).
	sessionTTL             = 7 * 24 * time.Hour
	sessionPersistInterval = 15 * time.Minute
	// lockout parameters for login attempts (per IP+username and per IP).
	maxAttempts   = 8
	ipMaxAttempts = 30
	attemptWindow = 10 * time.Minute
)

// ErrInvalidCredentials is returned on a bad username/password.
var ErrInvalidCredentials = errors.New("invalid credentials")

// ErrRateLimited is returned when too many failed logins occur.
var ErrRateLimited = errors.New("too many attempts, try again later")

var (
	localInterfaceIPs = make(map[netip.Addr]bool)
	dummyPasswordHash string
)

func init() {
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil {
				continue
			}
			if addr, ok := netip.AddrFromSlice(ip); ok {
				addr = addr.Unmap()
				if !addr.IsUnspecified() && !addr.IsMulticast() {
					localInterfaceIPs[addr] = true
				}
			}
		}
	}
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	if h, err := crypto.HashPassword(hex.EncodeToString(b)); err == nil {
		dummyPasswordHash = h
	}
}

type session struct {
	userID           int64
	username         string
	role             string
	mustChange       bool
	csrf             string
	expires          time.Time
	persistedExpires time.Time
}

type attempt struct {
	count int
	first time.Time
}

// Manager holds sessions and login state.
type Manager struct {
	store *store.Store
	now   func() time.Time

	mu         sync.Mutex
	sessions   map[string]*session
	attempts   map[string]*attempt // by ip|lowercased_username
	ipAttempts map[string]*attempt // by client IP
}

// NewManager creates an auth manager backed by the store.
func NewManager(st *store.Store) *Manager {
	return &Manager{
		store:      st,
		now:        time.Now,
		sessions:   make(map[string]*session),
		attempts:   make(map[string]*attempt),
		ipAttempts: make(map[string]*attempt),
	}
}

func (m *Manager) currentTime() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}

// SeedAdmin creates the default admin account if no operators exist.
// If password is empty, a random 20-character base64url password is generated
// and logged once to stderr.
func (m *Manager) SeedAdmin(username, password string) error {
	n, err := m.store.CountAppUsers()
	if err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	if password == "" {
		b := make([]byte, 15)
		if _, err := rand.Read(b); err != nil {
			return err
		}
		password = base64.RawURLEncoding.EncodeToString(b)
		fmt.Fprintf(os.Stderr, "frps-deploy-manager: initial password for %q: %s (change on first login)\n", username, password)
	}
	hash, err := crypto.HashPassword(password)
	if err != nil {
		return err
	}
	_, err = m.store.CreateAppUser(username, hash, store.RoleAdmin, true) // force change of the seeded default
	return err
}

func accountAttemptKey(ip, username string) string {
	return ip + "|" + strings.ToLower(username)
}

// Login verifies credentials and creates a session, returning the session token
// and CSRF token. It enforces per-IP+username and per-IP attempt limits.
func (m *Manager) Login(username, password, ip string) (token, csrf string, err error) {
	key := accountAttemptKey(ip, username)
	if m.rateLimited(key) || m.ipRateLimited(ip) {
		return "", "", ErrRateLimited
	}
	u, err := m.store.GetAppUserByUsername(username)
	if err != nil {
		if dummyPasswordHash != "" {
			_, _ = crypto.VerifyPassword(password, dummyPasswordHash)
		}
		m.recordFailure(key)
		m.recordIPFailure(ip)
		return "", "", ErrInvalidCredentials
	}
	ok, err := crypto.VerifyPassword(password, u.PwHash)
	if err != nil || !ok {
		m.recordFailure(key)
		m.recordIPFailure(ip)
		return "", "", ErrInvalidCredentials
	}
	m.clearAttempts(key)
	m.clearIP(ip)

	token = randomToken()
	csrf = randomToken()
	exp := m.currentTime().Add(sessionTTL)
	m.mu.Lock()
	m.sessions[token] = &session{
		userID:           u.ID,
		username:         username,
		role:             u.Role,
		mustChange:       u.MustChangePassword,
		csrf:             csrf,
		expires:          exp,
		persistedExpires: exp,
	}
	m.mu.Unlock()
	// Persist so the login survives a restart.
	_ = m.store.SaveSession(store.Session{Token: token, Username: username, CSRF: csrf, ExpiresAt: exp.Unix()})
	return token, csrf, nil
}

// Logout invalidates a session token.
func (m *Manager) Logout(token string) {
	m.mu.Lock()
	delete(m.sessions, token)
	m.mu.Unlock()
	_ = m.store.DeleteSession(token)
}

// InvalidateUser removes all cached and persisted sessions for an account.
func (m *Manager) InvalidateUser(username string) {
	m.mu.Lock()
	for token, s := range m.sessions {
		if s.username == username {
			delete(m.sessions, token)
		}
	}
	m.mu.Unlock()
	_ = m.store.DeleteSessionsForUsername(username)
}

// SweepExpired removes expired cached sessions, rate-limit counters, and
// persisted expired sessions.
func (m *Manager) SweepExpired(now time.Time) {
	m.mu.Lock()
	for token, s := range m.sessions {
		if now.After(s.expires) {
			delete(m.sessions, token)
		}
	}
	for k, a := range m.attempts {
		if now.Sub(a.first) > attemptWindow {
			delete(m.attempts, k)
		}
	}
	for ip, a := range m.ipAttempts {
		if now.Sub(a.first) > attemptWindow {
			delete(m.ipAttempts, ip)
		}
	}
	m.mu.Unlock()
	if m.store != nil {
		_ = m.store.DeleteExpiredSessions(now.Unix())
	}
}

// lookup returns a value copy of the session for a token, sliding its expiry,
// or false. On a cold cache (e.g. after a restart) it falls back to the
// persisted session and fails closed if the user no longer exists.
func (m *Manager) lookup(token string) (session, bool) {
	if token == "" {
		return session{}, false
	}
	now := m.currentTime()

	m.mu.Lock()
	if s := m.sessions[token]; s != nil {
		if now.After(s.expires) {
			delete(m.sessions, token)
			m.mu.Unlock()
			_ = m.store.DeleteSession(token)
			return session{}, false
		}
		s.expires = now.Add(sessionTTL)
		needPersist := s.expires.Sub(s.persistedExpires) > sessionPersistInterval
		if needPersist {
			s.persistedExpires = s.expires
		}
		cp := *s
		m.mu.Unlock()
		if needPersist {
			_ = m.store.SaveSession(store.Session{
				Token:     token,
				Username:  cp.username,
				CSRF:      cp.csrf,
				ExpiresAt: cp.expires.Unix(),
			})
		}
		return cp, true
	}
	m.mu.Unlock()

	// Cache miss — try the persisted store (survives restart).
	ps, err := m.store.GetSession(token)
	if err != nil {
		return session{}, false
	}
	exp := time.Unix(ps.ExpiresAt, 0)
	if now.After(exp) {
		_ = m.store.DeleteSession(token)
		return session{}, false
	}
	au, err := m.store.GetAppUserByUsername(ps.Username)
	if err != nil {
		// Fail closed when user lookup fails during re-hydration.
		_ = m.store.DeleteSession(token)
		return session{}, false
	}

	newExp := now.Add(sessionTTL)
	needPersist := newExp.Sub(exp) > sessionPersistInterval
	persisted := exp
	if needPersist {
		persisted = newExp
	}
	loaded := &session{
		userID:           au.ID,
		username:         ps.Username,
		role:             au.Role,
		mustChange:       au.MustChangePassword,
		csrf:             ps.CSRF,
		expires:          newExp,
		persistedExpires: persisted,
	}

	m.mu.Lock()
	if existing := m.sessions[token]; existing != nil {
		existing.expires = newExp
		needPersist = existing.expires.Sub(existing.persistedExpires) > sessionPersistInterval
		if needPersist {
			existing.persistedExpires = existing.expires
		}
		cp := *existing
		m.mu.Unlock()
		if needPersist {
			_ = m.store.SaveSession(store.Session{
				Token:     token,
				Username:  cp.username,
				CSRF:      cp.csrf,
				ExpiresAt: cp.expires.Unix(),
			})
		}
		return cp, true
	}
	m.sessions[token] = loaded
	cp := *loaded
	m.mu.Unlock()

	if needPersist {
		_ = m.store.SaveSession(store.Session{
			Token:     token,
			Username:  cp.username,
			CSRF:      cp.csrf,
			ExpiresAt: cp.expires.Unix(),
		})
	}
	return cp, true
}

// --- request helpers ---

type ctxKey int

const userKey ctxKey = 0

// Middleware requires a valid session (or an fdm_ak_ Admin API key); otherwise
// redirects browsers to /login (or sets HX-Redirect for HTMX requests) and
// returns 401 for /api requests.
func (m *Manager) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawKey, hasPrefix, hasHeader := extractAPIKey(r)
		if hasPrefix {
			ui, ok := m.authenticateAPIKey(rawKey, ClientIP(r))
			if !ok {
				writeUnauthorized(w, r)
				return
			}
			if r.URL.Path == "/change-password" || r.URL.Path == "/logout" {
				http.Error(w, "forbidden for API key", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userKey, ui)))
			return
		}

		c, _ := r.Cookie(CookieName)
		var tok string
		if c != nil {
			tok = c.Value
		}
		s, ok := m.lookup(tok)
		if !ok {
			if hasHeader {
				m.recordIPFailure(ClientIP(r))
				writeUnauthorized(w, r)
				return
			}
			if isAPI(r) {
				writeUnauthorized(w, r)
			} else if r.Header.Get("HX-Request") == "true" {
				w.Header().Set("HX-Redirect", "/login")
				http.Error(w, "unauthorized", http.StatusUnauthorized)
			} else {
				http.Redirect(w, r, "/login", http.StatusSeeOther)
			}
			return
		}
		// CSRF for mutating requests.
		if isMutating(r.Method) && !m.checkCSRF(r, s.csrf) {
			http.Error(w, "invalid CSRF token", http.StatusForbidden)
			return
		}
		// Force a password change before anything else.
		if s.mustChange && r.URL.Path != "/change-password" && r.URL.Path != "/logout" {
			if r.Header.Get("HX-Request") == "true" {
				w.Header().Set("HX-Redirect", "/change-password")
				http.Error(w, "password change required", http.StatusForbidden)
			} else {
				http.Redirect(w, r, "/change-password", http.StatusSeeOther)
			}
			return
		}
		next.ServeHTTP(w, r.WithContext(withUser(r, s)))
	})
}

func writeUnauthorized(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/v1/") {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"unauthorized"}` + "\n"))
		return
	}
	http.Error(w, "unauthorized", http.StatusUnauthorized)
}

func extractAPIKey(r *http.Request) (rawKey string, hasPrefix bool, hasBearerOrKeyHeader bool) {
	if v := strings.TrimSpace(r.Header.Get("X-API-Key")); v != "" {
		return v, strings.HasPrefix(v, store.APIKeyPrefix), true
	}
	if hdr := strings.TrimSpace(r.Header.Get("Authorization")); len(hdr) > 7 && strings.EqualFold(hdr[:7], "Bearer ") {
		if v := strings.TrimSpace(hdr[7:]); v != "" {
			return v, strings.HasPrefix(v, store.APIKeyPrefix), true
		}
	}
	return "", false, false
}

func (m *Manager) authenticateAPIKey(rawKey, ip string) (userInfo, bool) {
	if m.ipRateLimited(ip) {
		return userInfo{}, false
	}
	ak, u, err := m.store.GetAPIKeyByRaw(rawKey)
	if err != nil {
		m.recordIPFailure(ip)
		return userInfo{}, false
	}
	m.clearIP(ip)
	nowUnix := m.currentTime().Unix()
	if ak.LastUsedAt == 0 || nowUnix-ak.LastUsedAt >= 300 {
		_ = m.store.TouchAPIKeyLastUsed(ak.ID, nowUnix)
	}
	return userInfo{
		id:        u.ID,
		name:      u.Username,
		role:      u.Role,
		apiKeyID:  ak.ID,
		viaAPIKey: true,
	}, true
}

// SetSessionCookie writes the session cookie.
func SetSessionCookie(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   RequestIsHTTPS(r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(sessionTTL.Seconds()),
	})
}

// ClearSessionCookie expires the session cookie.
func ClearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: CookieName, Value: "", Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: -1,
	})
}

// SessionUser returns the authenticated username from the request's session
// cookie (validating + sliding it), or "". Used by the dashboard proxy, which
// shares the session cookie (cookies are not port-scoped).
func (m *Manager) SessionUser(r *http.Request) string {
	s, ok := m.lookup(CookieValue(r))
	if !ok {
		return ""
	}
	return s.username
}

// CurrentUser returns the authenticated username, or "".
func CurrentUser(r *http.Request) string {
	v, _ := r.Context().Value(userKey).(userInfo)
	return v.name
}

// CSRFToken returns the CSRF token for the current session, or "".
func CSRFToken(r *http.Request) string {
	v, _ := r.Context().Value(userKey).(userInfo)
	return v.csrf
}

// CurrentUserID returns the authenticated operator's id, or 0.
func CurrentUserID(r *http.Request) int64 {
	v, _ := r.Context().Value(userKey).(userInfo)
	return v.id
}

// CurrentRole returns the authenticated operator's role, or "".
func CurrentRole(r *http.Request) string {
	v, _ := r.Context().Value(userKey).(userInfo)
	return v.role
}

// IsAdmin reports whether the current operator is an admin.
func IsAdmin(r *http.Request) bool {
	return CurrentRole(r) == "admin"
}

// CookieValue returns the raw session token from the request cookie.
func CookieValue(r *http.Request) string {
	c, _ := r.Cookie(CookieName)
	if c == nil {
		return ""
	}
	return c.Value
}

func (m *Manager) checkCSRF(r *http.Request, want string) bool {
	got := r.Header.Get("X-CSRF-Token")
	if got == "" {
		got = r.FormValue("_csrf")
	}
	return got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// --- rate limiting ---

func (m *Manager) isMapLimited(attempts map[string]*attempt, key string, limit int) bool {
	if key == "" {
		return false
	}
	now := m.currentTime()
	m.mu.Lock()
	defer m.mu.Unlock()
	a := attempts[key]
	if a == nil {
		return false
	}
	if now.Sub(a.first) > attemptWindow {
		delete(attempts, key)
		return false
	}
	return a.count >= limit
}

func (m *Manager) recordMapFailure(attempts map[string]*attempt, key string) {
	if key == "" {
		return
	}
	now := m.currentTime()
	m.mu.Lock()
	defer m.mu.Unlock()
	a := attempts[key]
	if a == nil || now.Sub(a.first) > attemptWindow {
		attempts[key] = &attempt{count: 1, first: now}
		return
	}
	a.count++
}

func (m *Manager) rateLimited(key string) bool {
	return m.isMapLimited(m.attempts, key, maxAttempts)
}

func (m *Manager) recordFailure(key string) {
	m.recordMapFailure(m.attempts, key)
}

func (m *Manager) clearAttempts(key string) {
	m.mu.Lock()
	delete(m.attempts, key)
	m.mu.Unlock()
}

func (m *Manager) ipRateLimited(ip string) bool {
	return m.isMapLimited(m.ipAttempts, ip, ipMaxAttempts)
}

func (m *Manager) recordIPFailure(ip string) {
	m.recordMapFailure(m.ipAttempts, ip)
}

func (m *Manager) clearIP(ip string) {
	m.mu.Lock()
	delete(m.ipAttempts, ip)
	m.mu.Unlock()
}

func peerHost(remoteAddr string) (string, netip.Addr, bool) {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	trimmed := strings.Trim(host, "[]")
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return trimmed, netip.Addr{}, false
	}
	return trimmed, addr.Unmap(), true
}

func isTrustedProxy(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || localInterfaceIPs[addr] {
		return true
	}
	raw := strings.TrimSpace(os.Getenv("FDM_TRUSTED_PROXIES"))
	if raw == "" {
		return false
	}
	for _, item := range strings.Split(raw, ",") {
		entry := strings.TrimSpace(item)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			if p, err := netip.ParsePrefix(entry); err == nil && p.Contains(addr) {
				return true
			}
			continue
		}
		if a, err := netip.ParseAddr(strings.Trim(entry, "[]")); err == nil && a.Unmap() == addr {
			return true
		}
	}
	return false
}

// ClientIP extracts the real client IP (no port) from r, walking
// X-Forwarded-For right-to-left only when the immediate peer is a trusted proxy.
func ClientIP(r *http.Request) string {
	host, peer, ok := peerHost(r.RemoteAddr)
	if !ok || !isTrustedProxy(peer) {
		return host
	}
	xffValues := r.Header.Values("X-Forwarded-For")
	for i := len(xffValues) - 1; i >= 0; i-- {
		parts := strings.Split(xffValues[i], ",")
		for j := len(parts) - 1; j >= 0; j-- {
			raw := strings.TrimSpace(parts[j])
			if raw == "" {
				continue
			}
			addr, err := netip.ParseAddr(strings.Trim(raw, "[]"))
			if err != nil {
				return host
			}
			addr = addr.Unmap()
			if !isTrustedProxy(addr) {
				return addr.String()
			}
		}
	}
	return host
}

// RequestIsHTTPS reports whether the request arrived over HTTPS (directly,
// forced via FDM_COOKIE_SECURE=1, or via X-Forwarded-Proto from a trusted proxy).
func RequestIsHTTPS(r *http.Request) bool {
	if r.TLS != nil || os.Getenv("FDM_COOKIE_SECURE") == "1" {
		return true
	}
	_, peer, ok := peerHost(r.RemoteAddr)
	return ok && isTrustedProxy(peer) && strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

// --- misc ---

type userInfo struct {
	id         int64
	name       string
	role       string
	csrf       string
	mustChange bool
	apiKeyID   int64
	viaAPIKey  bool
}

// IsAPIKeyAuth reports whether the current request authenticated via an Admin API key.
func IsAPIKeyAuth(r *http.Request) bool {
	v, _ := r.Context().Value(userKey).(userInfo)
	return v.viaAPIKey
}

// CurrentAPIKeyID returns the API key ID used for the current request, or 0.
func CurrentAPIKeyID(r *http.Request) int64 {
	v, _ := r.Context().Value(userKey).(userInfo)
	return v.apiKeyID
}

func withUser(r *http.Request, s session) context.Context {
	return context.WithValue(r.Context(), userKey, userInfo{id: s.userID, name: s.username, role: s.role, csrf: s.csrf, mustChange: s.mustChange})
}

// MustChangePassword reports whether the current operator must change their
// password before continuing.
func MustChangePassword(r *http.Request) bool {
	v, _ := r.Context().Value(userKey).(userInfo)
	return v.mustChange
}

func randomToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func isAPI(r *http.Request) bool {
	return len(r.URL.Path) >= 5 && r.URL.Path[:5] == "/api/"
}

func isMutating(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}
