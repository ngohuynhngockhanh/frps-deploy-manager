package auth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/crypto"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/store"
)

func testAuthStore(t *testing.T) (*store.Store, *Manager) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st, NewManager(st)
}

func TestSeedAdminRandomAndExplicit(t *testing.T) {
	st, m := testAuthStore(t)
	if err := m.SeedAdmin("admin", ""); err != nil {
		t.Fatalf("SeedAdmin random: %v", err)
	}
	u, err := st.GetAppUserByUsername("admin")
	if err != nil {
		t.Fatalf("get admin: %v", err)
	}
	if !u.MustChangePassword || u.Role != store.RoleAdmin {
		t.Fatalf("unexpected seeded admin: %+v", u)
	}

	_, m2 := testAuthStore(t)
	if err := m2.SeedAdmin("admin", "explicit-secret-pw"); err != nil {
		t.Fatalf("SeedAdmin explicit: %v", err)
	}
	if _, _, err := m2.Login("admin", "explicit-secret-pw", "127.0.0.1"); err != nil {
		t.Fatalf("login with explicit seeded password failed: %v", err)
	}
}

func TestLoginRateLimitPerIPAndAccount(t *testing.T) {
	st, m := testAuthStore(t)
	hash, err := crypto.HashPassword("correct-pw")
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if _, err := st.CreateAppUser("admin", hash, store.RoleAdmin, false); err != nil {
		t.Fatalf("create user: %v", err)
	}

	// 8 failures from attacker IP locks admin ONLY for attacker IP.
	for i := 0; i < maxAttempts; i++ {
		if _, _, err := m.Login("ADMIN", "wrong", "198.51.100.1"); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d err = %v", i, err)
		}
	}
	if _, _, err := m.Login("admin", "correct-pw", "198.51.100.1"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited on attacker IP, got %v", err)
	}

	// Legitimate operator from a different IP can still log in.
	if tok, _, err := m.Login("admin", "correct-pw", "203.0.113.10"); err != nil || tok == "" {
		t.Fatalf("expected different IP not to be locked out, got err=%v", err)
	}

	// Unknown username also exercises dummy verification and obeys IP rate limit.
	for i := 0; i < ipMaxAttempts; i++ {
		uname := "missing-" + string(rune('a'+(i%26))) + string(rune('0'+(i/26)))
		_, _, _ = m.Login(uname, "pw", "198.51.100.2")
	}
	if _, _, err := m.Login("admin", "correct-pw", "198.51.100.2"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("expected ipMaxAttempts lockout, got %v", err)
	}
}

func TestLookupConcurrencyAndThrottledPersist(t *testing.T) {
	st, m := testAuthStore(t)
	now := time.Unix(1700000000, 0)
	m.now = func() time.Time { return now }

	hash, _ := crypto.HashPassword("pw")
	_, _ = st.CreateAppUser("admin", hash, store.RoleAdmin, false)

	tok, _, err := m.Login("admin", "pw", "127.0.0.1")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	initialExp := now.Add(sessionTTL).Unix()

	// Within 15m: DB expires_at should NOT be updated.
	now = now.Add(5 * time.Minute)
	if s, ok := m.lookup(tok); !ok || s.username != "admin" {
		t.Fatalf("lookup failed: ok=%v", ok)
	}
	ps, err := st.GetSession(tok)
	if err != nil || ps.ExpiresAt != initialExp {
		t.Fatalf("expected throttled persist to keep %d, got %d err=%v", initialExp, ps.ExpiresAt, err)
	}

	// Past 15m: DB expires_at SHOULD advance.
	now = now.Add(16 * time.Minute)
	if _, ok := m.lookup(tok); !ok {
		t.Fatal("lookup after 21m failed")
	}
	ps2, err := st.GetSession(tok)
	if err != nil || ps2.ExpiresAt <= initialExp {
		t.Fatalf("expected persisted expiry to advance beyond %d, got %d err=%v", initialExp, ps2.ExpiresAt, err)
	}

	// Concurrent lookups under -race must be race-free.
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if _, ok := m.lookup(tok); !ok {
					t.Errorf("concurrent lookup failed")
				}
			}
		}()
	}
	wg.Wait()
}

func TestColdRehydrationFailsClosedIfUserMissing(t *testing.T) {
	st, m := testAuthStore(t)
	hash, _ := crypto.HashPassword("pw")
	u, _ := st.CreateAppUser("mgr", hash, store.RoleManager, false)

	tok, _, err := m.Login("mgr", "pw", "127.0.0.1")
	if err != nil {
		t.Fatalf("login: %v", err)
	}

	// Delete user directly in DB and simulate restart (fresh Manager).
	if err := st.DeleteAppUser(u.ID); err != nil {
		t.Fatalf("delete user: %v", err)
	}
	mRestart := NewManager(st)
	if _, ok := mRestart.lookup(tok); ok {
		t.Fatal("expected cold re-hydration to fail closed when user is missing")
	}
	if _, err := st.GetSession(tok); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected orphaned session to be deleted, got %v", err)
	}
}

func TestMiddlewareHTMXRedirects(t *testing.T) {
	st, m := testAuthStore(t)
	if err := m.SeedAdmin("admin", "pw"); err != nil {
		t.Fatalf("seed: %v", err)
	}
	handler := m.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Unauthenticated HTMX request -> 401 + HX-Redirect: /login.
	reqUnauth := httptest.NewRequest(http.MethodGet, "/servers/1", nil)
	reqUnauth.Header.Set("HX-Request", "true")
	wUnauth := httptest.NewRecorder()
	handler.ServeHTTP(wUnauth, reqUnauth)
	if wUnauth.Code != http.StatusUnauthorized || wUnauth.Header().Get("HX-Redirect") != "/login" {
		t.Fatalf("unauth HTMX: code=%d hx-redirect=%q", wUnauth.Code, wUnauth.Header().Get("HX-Redirect"))
	}

	// Unauthenticated /api request -> 401 without HX-Redirect.
	reqAPI := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	reqAPI.Header.Set("HX-Request", "true")
	wAPI := httptest.NewRecorder()
	handler.ServeHTTP(wAPI, reqAPI)
	if wAPI.Code != http.StatusUnauthorized || wAPI.Header().Get("HX-Redirect") != "" {
		t.Fatalf("unauth API: code=%d hx-redirect=%q", wAPI.Code, wAPI.Header().Get("HX-Redirect"))
	}

	// Authenticated with mustChange -> 403 + HX-Redirect: /change-password.
	tok, _, err := m.Login("admin", "pw", "127.0.0.1")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	reqMust := httptest.NewRequest(http.MethodGet, "/servers/1", nil)
	reqMust.Header.Set("HX-Request", "true")
	reqMust.AddCookie(&http.Cookie{Name: CookieName, Value: tok})
	wMust := httptest.NewRecorder()
	handler.ServeHTTP(wMust, reqMust)
	if wMust.Code != http.StatusForbidden || wMust.Header().Get("HX-Redirect") != "/change-password" {
		t.Fatalf("mustChange HTMX: code=%d hx-redirect=%q", wMust.Code, wMust.Header().Get("HX-Redirect"))
	}

	// Normal browser request with mustChange -> 303 /change-password.
	reqBrowser := httptest.NewRequest(http.MethodGet, "/", nil)
	reqBrowser.AddCookie(&http.Cookie{Name: CookieName, Value: tok})
	wBrowser := httptest.NewRecorder()
	handler.ServeHTTP(wBrowser, reqBrowser)
	if wBrowser.Code != http.StatusSeeOther || wBrowser.Header().Get("Location") != "/change-password" {
		t.Fatalf("mustChange browser: code=%d loc=%q", wBrowser.Code, wBrowser.Header().Get("Location"))
	}
	_ = st
}

func TestSweepExpired(t *testing.T) {
	st, m := testAuthStore(t)
	t0 := time.Unix(1700000000, 0)
	m.now = func() time.Time { return t0 }

	hash, _ := crypto.HashPassword("pw")
	_, _ = st.CreateAppUser("admin", hash, store.RoleAdmin, false)

	tok, _, _ := m.Login("admin", "pw", "127.0.0.1")
	_, _, _ = m.Login("admin", "wrong", "198.51.100.5")

	m.SweepExpired(t0.Add(time.Minute))
	if len(m.sessions) != 1 || len(m.attempts) != 1 || len(m.ipAttempts) != 1 {
		t.Fatalf("SweepExpired removed active entries: sess=%d att=%d ip=%d", len(m.sessions), len(m.attempts), len(m.ipAttempts))
	}

	m.SweepExpired(t0.Add(sessionTTL + time.Second))
	if len(m.sessions) != 0 || len(m.attempts) != 0 || len(m.ipAttempts) != 0 {
		t.Fatalf("SweepExpired left expired entries: sess=%d att=%d ip=%d", len(m.sessions), len(m.attempts), len(m.ipAttempts))
	}
	if _, err := st.GetSession(tok); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected DB session swept, got %v", err)
	}
}
