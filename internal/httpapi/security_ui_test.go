package httpapi

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/auth"
	appcrypto "github.com/ngohuynhngockhanh/frps-deploy-manager/internal/crypto"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/remote"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/store"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestSecurityHeadersAndCSP(t *testing.T) {
	d, st := testHTTPDeps(t)
	createOperator(t, st, "root", "root-password", store.RoleAdmin)
	router := NewRouter(d)

	// Public /login gets strict control-plane CSP + security headers.
	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	req.RemoteAddr = "127.0.0.1:41234"
	req.Header.Set("X-Forwarded-Proto", "https")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("GET /login = %d", w.Code)
	}
	if got := w.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("X-Frame-Options = %q", got)
	}
	if got := w.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q", got)
	}
	if got := w.Header().Get("Referrer-Policy"); got != "strict-origin-when-cross-origin" {
		t.Fatalf("Referrer-Policy = %q", got)
	}
	if got := w.Header().Get("Strict-Transport-Security"); !strings.Contains(got, "max-age=31536000") {
		t.Fatalf("HSTS missing on trusted HTTPS request: %q", got)
	}
	csp := w.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("unexpected control-plane CSP: %q", csp)
	}
	if strings.Contains(w.Body.String(), "/static/htmx.min.js") {
		t.Fatalf("/login should not load app JS")
	}

	// /dash/ uses proxy-safe CSP.
	rDash := authenticatedRequest(t, d, http.MethodGet, "/dash/999/", "root", "root-password", nil)
	wDash := httptest.NewRecorder()
	router.ServeHTTP(wDash, rDash)
	if got := wDash.Header().Get("Content-Security-Policy"); got != "frame-ancestors 'none'; object-src 'none'; base-uri 'none'" {
		t.Fatalf("/dash/ CSP = %q", got)
	}
}

func TestSSRFBlockedIPs(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"127.10.20.30",
		"::1",
		"::ffff:127.0.0.1",
		"10.0.0.5",
		"172.16.1.2",
		"192.168.1.1",
		"169.254.169.254",
		"fe80::1",
		"224.0.0.1",
		"0.0.0.0",
		"100.64.1.1",
		"fc00::1",
	}
	for _, s := range blocked {
		ip := net.ParseIP(s)
		if !isBlockedIP(ip) {
			t.Errorf("expected %s to be blocked", s)
		}
	}
	if !isBlockedIP(nil) {
		t.Errorf("expected nil IP to be blocked")
	}
	for _, pub := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if isBlockedIP(net.ParseIP(pub)) {
			t.Errorf("expected public IP %s to be allowed", pub)
		}
	}
}

func TestHTMXRedirectsOnUnauthAndMustChange(t *testing.T) {
	d, st := testHTTPDeps(t)
	router := NewRouter(d)

	// Unauthenticated HTMX request -> 401 + HX-Redirect: /login
	req := httptest.NewRequest(http.MethodGet, "/servers/1/frp-users", nil)
	req.Header.Set("HX-Request", "true")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized || w.Header().Get("HX-Redirect") != "/login" {
		t.Fatalf("unauth htmx: code=%d HX-Redirect=%q", w.Code, w.Header().Get("HX-Redirect"))
	}

	// MustChange HTMX request -> 403 + HX-Redirect: /change-password
	hash, _ := appcrypto.HashPassword("temp-password-1")
	_, err := st.CreateAppUser("mgr-mc", hash, store.RoleManager, true)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	req2 := authenticatedRequest(t, d, http.MethodGet, "/", "mgr-mc", "temp-password-1", nil)
	req2.Header.Set("HX-Request", "true")
	w2 := httptest.NewRecorder()
	router.ServeHTTP(w2, req2)
	if w2.Code != http.StatusForbidden || w2.Header().Get("HX-Redirect") != "/change-password" {
		t.Fatalf("mustChange htmx: code=%d HX-Redirect=%q", w2.Code, w2.Header().Get("HX-Redirect"))
	}
}

func TestDashProxySecurityAndMultiTabRouting(t *testing.T) {
	d, st := testHTTPDeps(t)
	createOperator(t, st, "root", "root-password", store.RoleAdmin)

	srvA, err := st.CreateServer(store.Server{
		Name: "site-a", Host: "203.0.113.10", SSHPort: 22, SSHUser: "root", AuthKind: "agent",
		Project: "frpsa", RemoteBase: "/root/frps", Domain: "a.example.com",
		BindPort: 9000, DashboardPort: 9001, VhostHTTPPort: 9002, FpmuPort: 9003,
		DashUser: "dashA", DashPassword: "pwA", Status: "ready",
	})
	if err != nil {
		t.Fatalf("create A: %v", err)
	}
	srvB, err := st.CreateServer(store.Server{
		Name: "site-b", Host: "203.0.113.11", SSHPort: 22, SSHUser: "root", AuthKind: "agent",
		Project: "frpsb", RemoteBase: "/root/frps", Domain: "b.example.com",
		BindPort: 9100, DashboardPort: 9101, VhostHTTPPort: 9102, FpmuPort: 9103,
		DashUser: "dashB", DashPassword: "pwB", Status: "ready",
	})
	if err != nil {
		t.Fatalf("create B: %v", err)
	}
	srvDraft, err := st.CreateServer(store.Server{
		Name: "site-draft", Host: "203.0.113.12", SSHPort: 22, SSHUser: "root", AuthKind: "agent",
		Project: "frpsc", RemoteBase: "/root/frps", Domain: "c.example.com",
		BindPort: 9200, DashboardPort: 9201, VhostHTTPPort: 9202, FpmuPort: 9203,
		Status: "draft",
	})
	if err != nil {
		t.Fatalf("create draft: %v", err)
	}

	var seenHost, seenCookie, seenCSRF, seenAuth string
	d.UpstreamTransport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		seenHost = req.URL.Host
		seenCookie = req.Header.Get("Cookie")
		seenCSRF = req.Header.Get("X-CSRF-Token")
		seenAuth = req.Header.Get("Authorization")

		resp := &http.Response{
			StatusCode: http.StatusFound,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("ok")),
		}
		resp.Header.Set("Set-Cookie", "upstream_secret=1; Path=/")
		if req.URL.Path == "/ext-redirect" {
			resp.Header.Set("Location", "https://evil.example.com/phish")
		} else if req.URL.Path == "/same-redirect" {
			resp.Header.Set("Location", "https://"+req.URL.Host+"/static/app")
		} else {
			resp.StatusCode = http.StatusOK
		}
		return resp, nil
	})
	router := NewRouter(d)

	// 1. Draft server returns 404.
	rDraft := authenticatedRequest(t, d, http.MethodGet, "/dash/"+strconv.FormatInt(srvDraft.ID, 10)+"/", "root", "root-password", nil)
	wDraft := httptest.NewRecorder()
	router.ServeHTTP(wDraft, rDraft)
	if wDraft.Code != http.StatusNotFound {
		t.Fatalf("draft dashProxy = %d, want 404", wDraft.Code)
	}

	// 2. /dash/?server=<id> redirects to /dash/<id>/ and sets Secure cookie on HTTPS.
	rInit := authenticatedRequest(t, d, http.MethodGet, "/dash/?server="+strconv.FormatInt(srvB.ID, 10), "root", "root-password", nil)
	rInit.RemoteAddr = "127.0.0.1:4567"
	rInit.Header.Set("X-Forwarded-Proto", "https")
	wInit := httptest.NewRecorder()
	router.ServeHTTP(wInit, rInit)
	if wInit.Code != http.StatusSeeOther || wInit.Header().Get("Location") != "/dash/"+strconv.FormatInt(srvB.ID, 10)+"/" {
		t.Fatalf("dash entry redirect = %d loc=%q", wInit.Code, wInit.Header().Get("Location"))
	}
	var dashCookie *http.Cookie
	for _, c := range wInit.Result().Cookies() {
		if c.Name == dashCookieName {
			dashCookie = c
		}
	}
	if dashCookie == nil || !dashCookie.Secure || !dashCookie.HttpOnly {
		t.Fatalf("expected Secure+HttpOnly fdm_dash_srv cookie, got %+v", dashCookie)
	}

	// 3. Multi-tab: Referer=/dash/<A>/ overrides cookie=B on /api/serverinfo, and strips Cookie/X-CSRF-Token/Authorization.
	rAPI := authenticatedRequest(t, d, http.MethodGet, "/api/serverinfo", "root", "root-password", nil)
	rAPI.AddCookie(&http.Cookie{Name: dashCookieName, Value: strconv.FormatInt(srvB.ID, 10)})
	rAPI.Header.Set("Referer", "https://fdm.example.com/dash/"+strconv.FormatInt(srvA.ID, 10)+"/")
	rAPI.Header.Set("X-CSRF-Token", "secret-csrf-token")
	rAPI.Header.Set("Authorization", "Bearer leaked-token")
	wAPI := httptest.NewRecorder()
	router.ServeHTTP(wAPI, rAPI)
	if wAPI.Code != http.StatusOK {
		t.Fatalf("api proxy = %d", wAPI.Code)
	}
	if seenHost != "a.example.com" {
		t.Fatalf("multi-tab Referer failed: routed to %q instead of a.example.com", seenHost)
	}
	if seenCookie != "" || seenCSRF != "" {
		t.Fatalf("control-plane headers leaked to upstream: cookie=%q csrf=%q", seenCookie, seenCSRF)
	}
	if !strings.HasPrefix(seenAuth, "Basic ") {
		t.Fatalf("expected Basic auth to upstream, got %q", seenAuth)
	}
	if got := wAPI.Header().Get("Set-Cookie"); got != "" {
		t.Fatalf("upstream Set-Cookie should be stripped, got %q", got)
	}

	// 4. External redirect blocked; same-host redirect rewritten under /dash/{id}/.
	rExt := authenticatedRequest(t, d, http.MethodGet, "/dash/"+strconv.FormatInt(srvA.ID, 10)+"/ext-redirect", "root", "root-password", nil)
	wExt := httptest.NewRecorder()
	router.ServeHTTP(wExt, rExt)
	if got := wExt.Header().Get("Location"); got != "/dash/"+strconv.FormatInt(srvA.ID, 10)+"/" {
		t.Fatalf("external redirect not blocked: Location=%q", got)
	}

	rSame := authenticatedRequest(t, d, http.MethodGet, "/dash/"+strconv.FormatInt(srvA.ID, 10)+"/same-redirect", "root", "root-password", nil)
	wSame := httptest.NewRecorder()
	router.ServeHTTP(wSame, rSame)
	if got := wSame.Header().Get("Location"); got != "/dash/"+strconv.FormatInt(srvA.ID, 10)+"/static/app" {
		t.Fatalf("same-host redirect rewrite = %q", got)
	}
}

func TestChangePasswordChecksCurrentAndInvalidatesAllSessions(t *testing.T) {
	d, st := testHTTPDeps(t)
	createOperator(t, st, "root", "old-password-123", store.RoleAdmin)
	router := NewRouter(d)

	// Open a second session that must be invalidated after password change.
	tok2, _, err := d.Auth.Login("root", "old-password-123", "127.0.0.2")
	if err != nil {
		t.Fatalf("second login: %v", err)
	}

	// Wrong current_password must be rejected.
	rBad := authenticatedRequest(t, d, http.MethodPost, "/change-password", "root", "old-password-123", url.Values{
		"current_password": {"wrong-pass"},
		"password":         {"new-password-456"},
		"confirm":          {"new-password-456"},
	})
	wBad := httptest.NewRecorder()
	router.ServeHTTP(wBad, rBad)
	if wBad.Code != http.StatusForbidden {
		t.Fatalf("wrong current_password status = %d, want 403", wBad.Code)
	}

	// Valid change redirects to /login?changed=1 and revokes ALL sessions (including tok2).
	rOK := authenticatedRequest(t, d, http.MethodPost, "/change-password", "root", "old-password-123", url.Values{
		"current_password": {"old-password-123"},
		"password":         {"new-password-456"},
		"confirm":          {"new-password-456"},
	})
	wOK := httptest.NewRecorder()
	router.ServeHTTP(wOK, rOK)
	if wOK.Code != http.StatusSeeOther || wOK.Header().Get("Location") != "/login?changed=1" {
		t.Fatalf("change password redirect = %d loc=%q", wOK.Code, wOK.Header().Get("Location"))
	}

	rCheck2 := httptest.NewRequest(http.MethodGet, "/", nil)
	rCheck2.AddCookie(&http.Cookie{Name: auth.CookieName, Value: tok2})
	wCheck2 := httptest.NewRecorder()
	router.ServeHTTP(wCheck2, rCheck2)
	if wCheck2.Code != http.StatusSeeOther || wCheck2.Header().Get("Location") != "/login" {
		t.Fatalf("second session should be invalidated after password change, got %d loc=%q", wCheck2.Code, wCheck2.Header().Get("Location"))
	}

	// /login?changed=1 renders Vietnamese success banner and sets login CSRF cookie.
	rLogin := httptest.NewRequest(http.MethodGet, "/login?changed=1", nil)
	wLogin := httptest.NewRecorder()
	router.ServeHTTP(wLogin, rLogin)
	if !strings.Contains(wLogin.Body.String(), "Mật khẩu đã được cập nhật") {
		t.Fatalf("expected changed=1 banner in /login")
	}
	var loginCSRF *http.Cookie
	for _, c := range wLogin.Result().Cookies() {
		if c.Name == loginCSRFCookie {
			loginCSRF = c
		}
	}
	if loginCSRF == nil || loginCSRF.Value == "" {
		t.Fatalf("expected login CSRF cookie")
	}

	// POST /login without matching CSRF cookie is rejected with 403.
	rNoCSRF := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(url.Values{
		"username": {"root"},
		"password": {"new-password-456"},
	}.Encode()))
	rNoCSRF.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	wNoCSRF := httptest.NewRecorder()
	router.ServeHTTP(wNoCSRF, rNoCSRF)
	if wNoCSRF.Code != http.StatusForbidden {
		t.Fatalf("POST /login without CSRF = %d, want 403", wNoCSRF.Code)
	}
}

func TestServerValidationAndFieldErrs(t *testing.T) {
	d, st := testHTTPDeps(t)
	createOperator(t, st, "root", "root-password", store.RoleAdmin)
	router := NewRouter(d)

	validForm := func() url.Values {
		return url.Values{
			"name":                 {"srv-1"},
			"host":                 {"203.0.113.10"},
			"ssh_user":             {"root"},
			"ssh_port":             {"6464"},
			"auth_kind":            {"agent"},
			"project":              {"frps"},
			"remote_base":          {"/root/inut-jsc"},
			"domain":               {"a.example.com"},
			"cert_email":           {"ops@example.com"},
			"bind_port":            {"9000"},
			"dashboard_port":       {"9001"},
			"vhost_http_port":      {"9002"},
			"fpmu_port":            {"9003"},
			"nat_port_start":       {"10000"},
			"nat_port_end":         {"60000"},
			"max_ports_per_client": {"50"},
			"dash_user":            {"admin"},
		}
	}

	cases := []struct {
		name  string
		mut   func(url.Values)
		field string
	}{
		{"newline in dash_password", func(v url.Values) { v.Set("dash_password", "abc\nxyz=1") }, "dash_password"},
		{"newline in cf_token", func(v url.Values) { v.Set("cf_token", "tok\r\nbad") }, "cf_token"},
		{"non-numeric bind_port", func(v url.Values) { v.Set("bind_port", "abc") }, "bind_port"},
		{"duplicate port", func(v url.Values) { v.Set("dashboard_port", "9000") }, "dashboard_port"},
		{"domain equals domain2", func(v url.Values) { v.Set("domain2", "A.EXAMPLE.COM") }, "domain2"},
		{"invalid host :::", func(v url.Values) { v.Set("host", ":::") }, "host"},
		{"dotdot in remote_base", func(v url.Values) { v.Set("remote_base", "/root/../etc") }, "remote_base"},
	}

	for _, tc := range cases {
		f := validForm()
		tc.mut(f)
		r := authenticatedRequest(t, d, http.MethodPost, "/servers", "root", "root-password", f)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("%s: status = %d, want 400", tc.name, w.Code)
		}
		if !strings.Contains(w.Body.String(), "field-err") {
			t.Fatalf("%s: expected inline field-err in body", tc.name)
		}
	}

	// Verify clear_cf_token clears existing secret on update.
	s, err := st.CreateServer(store.Server{
		Name: "srv-cf", Host: "203.0.113.20", SSHPort: 6464, SSHUser: "root", AuthKind: "agent",
		Project: "frps", RemoteBase: "/root/inut-jsc", Domain: "cf.example.com",
		BindPort: 9000, DashboardPort: 9001, VhostHTTPPort: 9002, FpmuPort: 9003,
		CFToken: "old-secret-1", CFToken2: "old-secret-2",
	})
	if err != nil {
		t.Fatalf("create server: %v", err)
	}
	fUpd := validForm()
	fUpd.Set("host", "203.0.113.20")
	fUpd.Set("domain", "cf.example.com")
	fUpd.Set("clear_cf_token", "1")
	fUpd.Set("clear_cf_token2", "1")
	rUpd := authenticatedRequest(t, d, http.MethodPost, "/servers/"+strconv.FormatInt(s.ID, 10), "root", "root-password", fUpd)
	wUpd := httptest.NewRecorder()
	router.ServeHTTP(wUpd, rUpd)
	if wUpd.Code != http.StatusSeeOther {
		t.Fatalf("update status = %d body=%s", wUpd.Code, wUpd.Body.String())
	}
	got, _ := st.GetServer(s.ID)
	if got.CFToken != "" || got.CFToken2 != "" {
		t.Fatalf("expected CF tokens cleared, got %q / %q", got.CFToken, got.CFToken2)
	}

	if validFrpToken("abc=123") {
		t.Fatalf("validFrpToken must reject '='")
	}
}

func TestFleetHealthRBACAndServerDetailDeployTabRBAC(t *testing.T) {
	d, st := testHTTPDeps(t)
	createOperator(t, st, "root", "root-password", store.RoleAdmin)
	mgr := createOperator(t, st, "mgr", "mgr-password", store.RoleManager)

	s1, _ := st.CreateServer(store.Server{
		Name: "s1", Host: "203.0.113.1", SSHPort: 22, SSHUser: "root", AuthKind: "agent",
		Project: "p1", RemoteBase: "/root/frps", Domain: "s1.example.com",
		BindPort: 9000, DashboardPort: 9001, VhostHTTPPort: 9002, FpmuPort: 9003,
		Status: "ready",
	})
	s2, _ := st.CreateServer(store.Server{
		Name: "s2", Host: "203.0.113.2", SSHPort: 22, SSHUser: "root", AuthKind: "agent",
		Project: "p2", RemoteBase: "/root/frps", Domain: "s2.example.com",
		BindPort: 9100, DashboardPort: 9101, VhostHTTPPort: 9102, FpmuPort: 9103,
		Status: "ready",
	})
	_ = st.SetUserServers(mgr.ID, []int64{s1.ID})

	d.UpstreamTransport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		body := `{"version":"0.61.0","clientCounts":3,"curConns":7,"totalTrafficOut":2048,"proxyTypeCount":{"tcp":2},"allowPortsStr":"10000-60000"}`
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(body)),
		}, nil
	})
	router := NewRouter(d)

	// Manager /fleet/health only returns s1.
	rHealth := authenticatedRequest(t, d, http.MethodGet, "/fleet/health", "mgr", "mgr-password", nil)
	wHealth := httptest.NewRecorder()
	router.ServeHTTP(wHealth, rHealth)
	if wHealth.Code != http.StatusOK {
		t.Fatalf("/fleet/health = %d", wHealth.Code)
	}
	var fh fleetHealthResponse
	if err := json.Unmarshal(wHealth.Body.Bytes(), &fh); err != nil {
		t.Fatalf("decode fleet health: %v", err)
	}
	if _, ok := fh.Servers[s1.ID]; !ok {
		t.Fatalf("expected s1 in manager fleet health")
	}
	if _, ok := fh.Servers[s2.ID]; ok {
		t.Fatalf("manager must NOT see unassigned server s2 in /fleet/health")
	}

	// Manager cannot access ?tab=deploy.
	rTab := authenticatedRequest(t, d, http.MethodGet, "/servers/"+strconv.FormatInt(s1.ID, 10)+"?tab=deploy", "mgr", "mgr-password", nil)
	wTab := httptest.NewRecorder()
	router.ServeHTTP(wTab, rTab)
	if wTab.Code != http.StatusForbidden {
		t.Fatalf("manager ?tab=deploy = %d, want 403", wTab.Code)
	}
}

func TestSSEDeployStreamEmitsStepAndDone(t *testing.T) {
	d, st := testHTTPDeps(t)
	createOperator(t, st, "root", "root-password", store.RoleAdmin)
	s, err := st.CreateServer(store.Server{
		Name: "sse-srv", Host: "203.0.113.5", SSHPort: 22, SSHUser: "root", AuthKind: "agent",
		Project: "frps", RemoteBase: "/root/frps", Domain: "sse.example.com",
		BindPort: 9000, DashboardPort: 9001, VhostHTTPPort: 9002, FpmuPort: 9003,
	})
	if err != nil {
		t.Fatalf("create server: %v", err)
	}
	d.Deployer = &remote.Deployer{Store: st}
	d.deployJobs = newDeployRegistry()
	router := NewRouter(d)

	// Start a synthetic job directly so the stream test is deterministic and doesn't require SSH.
	job, started := d.deployJobs.start(s, "root")
	if !started {
		t.Fatalf("expected job to start")
	}

	// Concurrent POST /deploy while active must return 409 Conflict.
	rBusy := authenticatedRequest(t, d, http.MethodPost, "/servers/"+strconv.FormatInt(s.ID, 10)+"/deploy", "root", "root-password", nil)
	wBusy := httptest.NewRecorder()
	router.ServeHTTP(wBusy, rBusy)
	if wBusy.Code != http.StatusConflict {
		t.Fatalf("busy POST /deploy = %d, want 409", wBusy.Code)
	}

	// Complete the job with one step and verify SSE stream emits step + done cleanly.
	go func() {
		time.Sleep(25 * time.Millisecond)
		job.appendStep("verify", true, "frps active")
		s.Status = "ready"
		s.FrpsVersion = "0.61.0"
		s.DashPassword = "masked-secret-pw"
		job.finish(s, nil)
		d.deployJobs.finish(job)
	}()

	ts := httptest.NewServer(router)
	defer ts.Close()

	token, _, err := d.Auth.Login("root", "root-password", "127.0.0.1")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/servers/"+strconv.FormatInt(s.ID, 10)+"/deploy/stream?job="+job.ID, nil)
	req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: token})
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("GET deploy/stream: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("stream status = %d", resp.StatusCode)
	}

	var buf bytes.Buffer
	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		line := scanner.Text()
		buf.WriteString(line)
		buf.WriteByte('\n')
		if line == "data: done" {
			break
		}
	}
	out := buf.String()
	if !strings.Contains(out, "event: step") || !strings.Contains(out, "event: done") {
		t.Fatalf("missing SSE events in stream:\n%s", out)
	}
	if !strings.Contains(out, "data-reveal-toggle=\"deploy-dash-pw\"") {
		t.Fatalf("expected masked DashPassword reveal toggle in final step:\n%s", out)
	}
}
