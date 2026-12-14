package auth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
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
	// Calling SeedAdmin again when users exist must be a no-op.
	if err := m2.SeedAdmin("admin", "different-pw"); err != nil {
		t.Fatalf("SeedAdmin no-op: %v", err)
	}
	if _, _, err := m2.Login("admin", "different-pw", "127.0.0.1"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected existing admin password preserved, got %v", err)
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

func TestLogoutInvalidateUserAndCookieHelpers(t *testing.T) {
	st, m := testAuthStore(t)
	hash, _ := crypto.HashPassword("pw")
	_, _ = st.CreateAppUser("admin", hash, store.RoleAdmin, false)
	_, _ = st.CreateAppUser("mgr", hash, store.RoleManager, false)

	tokAdmin, _, err := m.Login("admin", "pw", "127.0.0.1")
	if err != nil {
		t.Fatalf("login admin: %v", err)
	}
	tokMgr1, _, _ := m.Login("mgr", "pw", "127.0.0.1")
	tokMgr2, _, _ := m.Login("mgr", "pw", "127.0.0.1")

	// CookieValue & SessionUser on request with valid cookie vs missing cookie.
	reqValid := httptest.NewRequest(http.MethodGet, "/", nil)
	reqValid.AddCookie(&http.Cookie{Name: CookieName, Value: tokAdmin})
	if got := CookieValue(reqValid); got != tokAdmin {
		t.Fatalf("CookieValue = %q, want %q", got, tokAdmin)
	}
	if got := m.SessionUser(reqValid); got != "admin" {
		t.Fatalf("SessionUser = %q, want admin", got)
	}
	reqMissing := httptest.NewRequest(http.MethodGet, "/", nil)
	if got := CookieValue(reqMissing); got != "" {
		t.Fatalf("CookieValue missing = %q, want empty", got)
	}
	if got := m.SessionUser(reqMissing); got != "" {
		t.Fatalf("SessionUser missing = %q, want empty", got)
	}

	// ClearSessionCookie sets MaxAge=-1.
	wClear := httptest.NewRecorder()
	ClearSessionCookie(wClear)
	if sc := wClear.Header().Get("Set-Cookie"); !strings.Contains(sc, CookieName+"=") || !strings.Contains(sc, "Max-Age=0") {
		t.Fatalf("ClearSessionCookie header = %q", sc)
	}

	// Logout clears tokAdmin from cache and DB.
	m.Logout(tokAdmin)
	if m.SessionUser(reqValid) != "" {
		t.Fatal("expected SessionUser empty after Logout")
	}
	if _, err := st.GetSession(tokAdmin); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected DB session deleted on Logout, got %v", err)
	}

	// InvalidateUser removes all sessions for mgr from cache and DB.
	m.InvalidateUser("mgr")
	if _, ok := m.lookup(tokMgr1); ok {
		t.Fatal("expected mgr session 1 invalidated")
	}
	if _, ok := m.lookup(tokMgr2); ok {
		t.Fatal("expected mgr session 2 invalidated")
	}
	if _, err := st.GetSession(tokMgr1); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected mgr DB session 1 deleted, got %v", err)
	}
}

func TestMiddlewareContextHelpersAndCSRF(t *testing.T) {
	st, m := testAuthStore(t)
	hash, _ := crypto.HashPassword("pw")
	admin, err := st.CreateAppUser("admin", hash, store.RoleAdmin, false)
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}
	mgr, err := st.CreateAppUser("mgr", hash, store.RoleManager, true)
	if err != nil {
		t.Fatalf("create mgr: %v", err)
	}

	// Unauthenticated context helpers return zero values.
	bareReq := httptest.NewRequest(http.MethodGet, "/", nil)
	if CurrentUser(bareReq) != "" || CurrentUserID(bareReq) != 0 || CurrentRole(bareReq) != "" ||
		IsAdmin(bareReq) || CSRFToken(bareReq) != "" || MustChangePassword(bareReq) {
		t.Fatal("expected zero values for unauthenticated request context")
	}

	var gotUser, gotRole, gotCSRF string
	var gotID int64
	var gotAdmin, gotMustChange bool
	handler := m.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUser = CurrentUser(r)
		gotID = CurrentUserID(r)
		gotRole = CurrentRole(r)
		gotAdmin = IsAdmin(r)
		gotCSRF = CSRFToken(r)
		gotMustChange = MustChangePassword(r)
		w.WriteHeader(http.StatusOK)
	}))

	// Unauthenticated normal browser request -> 303 /login.
	wBrowserUnauth := httptest.NewRecorder()
	handler.ServeHTTP(wBrowserUnauth, httptest.NewRequest(http.MethodGet, "/servers", nil))
	if wBrowserUnauth.Code != http.StatusSeeOther || wBrowserUnauth.Header().Get("Location") != "/login" {
		t.Fatalf("unauth browser: code=%d loc=%q", wBrowserUnauth.Code, wBrowserUnauth.Header().Get("Location"))
	}

	tok, csrf, err := m.Login("admin", "pw", "127.0.0.1")
	if err != nil {
		t.Fatalf("login: %v", err)
	}

	// Valid GET populates all context helpers.
	reqOK := httptest.NewRequest(http.MethodGet, "/servers", nil)
	reqOK.AddCookie(&http.Cookie{Name: CookieName, Value: tok})
	wOK := httptest.NewRecorder()
	handler.ServeHTTP(wOK, reqOK)
	if wOK.Code != http.StatusOK {
		t.Fatalf("authenticated GET code = %d", wOK.Code)
	}
	if gotUser != "admin" || gotID != admin.ID || gotRole != store.RoleAdmin || !gotAdmin || gotCSRF != csrf || gotMustChange {
		t.Fatalf("context mismatch: user=%q id=%d role=%q admin=%v csrf=%q mustChange=%v",
			gotUser, gotID, gotRole, gotAdmin, gotCSRF, gotMustChange)
	}

	// Mutating request without CSRF -> 403.
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		reqBad := httptest.NewRequest(method, "/servers/1", nil)
		reqBad.AddCookie(&http.Cookie{Name: CookieName, Value: tok})
		wBad := httptest.NewRecorder()
		handler.ServeHTTP(wBad, reqBad)
		if wBad.Code != http.StatusForbidden {
			t.Fatalf("%s missing CSRF: code=%d, want 403", method, wBad.Code)
		}
	}

	// Mutating request with invalid CSRF -> 403.
	reqWrongCSRF := httptest.NewRequest(http.MethodPost, "/servers/1", nil)
	reqWrongCSRF.AddCookie(&http.Cookie{Name: CookieName, Value: tok})
	reqWrongCSRF.Header.Set("X-CSRF-Token", "wrong-token")
	wWrongCSRF := httptest.NewRecorder()
	handler.ServeHTTP(wWrongCSRF, reqWrongCSRF)
	if wWrongCSRF.Code != http.StatusForbidden {
		t.Fatalf("invalid CSRF header: code=%d, want 403", wWrongCSRF.Code)
	}

	// Mutating request with valid X-CSRF-Token header -> 200.
	reqHeaderCSRF := httptest.NewRequest(http.MethodPost, "/servers/1", nil)
	reqHeaderCSRF.AddCookie(&http.Cookie{Name: CookieName, Value: tok})
	reqHeaderCSRF.Header.Set("X-CSRF-Token", csrf)
	wHeaderCSRF := httptest.NewRecorder()
	handler.ServeHTTP(wHeaderCSRF, reqHeaderCSRF)
	if wHeaderCSRF.Code != http.StatusOK {
		t.Fatalf("valid CSRF header: code=%d, want 200", wHeaderCSRF.Code)
	}

	// Mutating request with valid _csrf form field -> 200.
	form := url.Values{"_csrf": {csrf}}
	reqFormCSRF := httptest.NewRequest(http.MethodPost, "/servers/1", strings.NewReader(form.Encode()))
	reqFormCSRF.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqFormCSRF.AddCookie(&http.Cookie{Name: CookieName, Value: tok})
	wFormCSRF := httptest.NewRecorder()
	handler.ServeHTTP(wFormCSRF, reqFormCSRF)
	if wFormCSRF.Code != http.StatusOK {
		t.Fatalf("valid _csrf form: code=%d, want 200", wFormCSRF.Code)
	}

	// User with mustChange=true is allowed on /change-password and /logout, and MustChangePassword(r) is true.
	tokMgr, _, err := m.Login("mgr", "pw", "127.0.0.1")
	if err != nil {
		t.Fatalf("login mgr: %v", err)
	}
	for _, allowed := range []string{"/change-password", "/logout"} {
		reqAllow := httptest.NewRequest(http.MethodGet, allowed, nil)
		reqAllow.AddCookie(&http.Cookie{Name: CookieName, Value: tokMgr})
		wAllow := httptest.NewRecorder()
		handler.ServeHTTP(wAllow, reqAllow)
		if wAllow.Code != http.StatusOK || !gotMustChange || gotID != mgr.ID || gotAdmin {
			t.Fatalf("%s for mustChange mgr: code=%d mustChange=%v id=%d admin=%v",
				allowed, wAllow.Code, gotMustChange, gotID, gotAdmin)
		}
	}
}

func TestLookupExpiryAndConcurrentColdRehydration(t *testing.T) {
	st, m := testAuthStore(t)
	now := time.Unix(1700000000, 0)
	m.now = func() time.Time { return now }

	hash, _ := crypto.HashPassword("pw")
	_, _ = st.CreateAppUser("admin", hash, store.RoleAdmin, false)

	tok, _, err := m.Login("admin", "pw", "127.0.0.1")
	if err != nil {
		t.Fatalf("login: %v", err)
	}

	// Empty token fails immediately.
	if _, ok := m.lookup(""); ok {
		t.Fatal("expected lookup(\"\") to return false")
	}

	// Concurrent cold rehydration on fresh manager after >15m triggers sliding persist.
	now2 := now.Add(20 * time.Minute)
	mCold := NewManager(st)
	mCold.now = func() time.Time { return now2 }

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if s, ok := mCold.lookup(tok); !ok || s.username != "admin" {
				t.Errorf("concurrent cold lookup failed: ok=%v", ok)
			}
		}()
	}
	wg.Wait()

	// Expired session in memory cache is evicted from cache and DB.
	now2 = now2.Add(sessionTTL + time.Second)
	if _, ok := mCold.lookup(tok); ok {
		t.Fatal("expected expired cached session to fail")
	}
	if _, err := st.GetSession(tok); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected expired session removed from DB, got %v", err)
	}

	// Expired session in DB during cold rehydration is deleted and fails closed.
	expiredDBKey := "expired-db-key"
	_ = st.SaveSession(store.Session{Token: expiredDBKey, Username: "admin", CSRF: "c", ExpiresAt: now2.Unix() - 10})
	mCold2 := NewManager(st)
	mCold2.now = func() time.Time { return now2 }
	if _, ok := mCold2.lookup(expiredDBKey); ok {
		t.Fatal("expected expired DB session on cold lookup to fail")
	}
	if _, err := st.GetSession(expiredDBKey); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected expired DB session deleted, got %v", err)
	}
}

func TestRateLimitWindowExpiry(t *testing.T) {
	st, m := testAuthStore(t)
	now := time.Unix(1700000000, 0)
	m.now = func() time.Time { return now }

	hash, _ := crypto.HashPassword("pw")
	_, _ = st.CreateAppUser("admin", hash, store.RoleAdmin, false)

	for i := 0; i < maxAttempts; i++ {
		_, _, _ = m.Login("admin", "bad", "198.51.100.9")
	}
	if _, _, err := m.Login("admin", "pw", "198.51.100.9"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("expected rate limited, got %v", err)
	}

	// Advancing past attemptWindow resets both per-account and per-IP counters.
	now = now.Add(attemptWindow + time.Second)
	if tok, _, err := m.Login("admin", "pw", "198.51.100.9"); err != nil || tok == "" {
		t.Fatalf("expected login to succeed after window expiry, got err=%v", err)
	}
}
