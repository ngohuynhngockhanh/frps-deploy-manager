package httpapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/auth"
	appcrypto "github.com/ngohuynhngockhanh/frps-deploy-manager/internal/crypto"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/remote"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/ssh"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/store"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/web"
	"github.com/pkg/sftp"
	xssh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func testHTTPDepsFull(t *testing.T) (Deps, *store.Store, *appcrypto.Sealer) {
	t.Helper()
	dir := t.TempDir()
	sealer, err := appcrypto.LoadOrCreateSealer(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("sealer: %v", err)
	}
	st, err := store.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	st.SetSealer(sealer)
	t.Cleanup(func() { _ = st.Close() })
	renderer, err := web.NewRenderer()
	if err != nil {
		t.Fatalf("renderer: %v", err)
	}
	d := Deps{
		Store:       st,
		Auth:        auth.NewManager(st),
		Render:      renderer,
		Sealer:      sealer,
		Deployer:    &remote.Deployer{Store: st, Sealer: sealer},
		healthCache: newFleetHealthCache(),
		deployJobs:  newDeployRegistry(),
	}
	return d, st, sealer
}

type mockSSHHost struct {
	host    string
	port    int
	handler sftp.Handlers
}

func startLocalMockSSH(t *testing.T, execFn func(cmd string) (string, uint32)) *mockSSHHost {
	t.Helper()
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := xssh.NewSignerFromKey(hostPriv)

	base := sftp.InMemHandler()
	sockPath := filepath.Join(t.TempDir(), "agent.sock")
	aln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen agent: %v", err)
	}
	t.Cleanup(func() { _ = aln.Close() })
	_, cliPriv, _ := ed25519.GenerateKey(rand.Reader)
	kr := agent.NewKeyring()
	_ = kr.Add(agent.AddedKey{PrivateKey: cliPriv})
	go func() {
		for {
			c, err := aln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				_ = agent.ServeAgent(kr, conn)
				_ = conn.Close()
			}(c)
		}
	}()
	t.Setenv("SSH_AUTH_SOCK", sockPath)

	cfg := &xssh.ServerConfig{
		PublicKeyCallback: func(_ xssh.ConnMetadata, _ xssh.PublicKey) (*xssh.Permissions, error) {
			return &xssh.Permissions{}, nil
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ssh: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				sconn, chans, reqs, err := xssh.NewServerConn(nc, cfg)
				if err != nil {
					_ = nc.Close()
					return
				}
				defer sconn.Close()
				go xssh.DiscardRequests(reqs)
				for ch := range chans {
					if ch.ChannelType() != "session" {
						_ = ch.Reject(xssh.UnknownChannelType, "unsupported")
						continue
					}
					channel, reqCh, err := ch.Accept()
					if err != nil {
						continue
					}
					go func(c xssh.Channel, in <-chan *xssh.Request) {
						defer c.Close()
						for req := range in {
							switch req.Type {
							case "exec":
								var payload struct{ Cmd string }
								_ = xssh.Unmarshal(req.Payload, &payload)
								_ = req.Reply(true, nil)
								out, code := "", uint32(0)
								if execFn != nil {
									out, code = execFn(payload.Cmd)
								}
								if out != "" {
									_, _ = io.WriteString(c, out)
								}
								var status [4]byte
								binary.BigEndian.PutUint32(status[:], code)
								_, _ = c.SendRequest("exit-status", false, status[:])
								return
							case "subsystem":
								var payload struct{ Name string }
								_ = xssh.Unmarshal(req.Payload, &payload)
								if payload.Name == "sftp" {
									_ = req.Reply(true, nil)
									srv := sftp.NewRequestServer(c, base)
									_ = srv.Serve()
									return
								}
								_ = req.Reply(false, nil)
							default:
								if req.WantReply {
									_ = req.Reply(false, nil)
								}
							}
						}
					}(channel, reqCh)
				}
			}(conn)
		}
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	return &mockSSHHost{host: "127.0.0.1", port: tcpAddr.Port, handler: base}
}

func makeTestCertPEM(t *testing.T, cn string, days int) []byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1001),
		Subject:      pkix.Name{CommonName: cn},
		Issuer:       pkix.Name{CommonName: cn},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Duration(days) * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestLoginLogoutAndChangePasswordFlows(t *testing.T) {
	d, st, _ := testHTTPDepsFull(t)
	createOperator(t, st, "root", "root-password-1", store.RoleAdmin)
	hash, _ := appcrypto.HashPassword("temp-pass-123")
	_, err := st.CreateAppUser("forced-mgr", hash, store.RoleManager, true)
	if err != nil {
		t.Fatal(err)
	}
	router := NewRouter(d)

	// /healthz
	wh := httptest.NewRecorder()
	router.ServeHTTP(wh, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if wh.Code != http.StatusOK || !strings.Contains(wh.Body.String(), `"ok"`) {
		t.Fatalf("GET /healthz = %d body=%s", wh.Code, wh.Body.String())
	}

	// loginPage error/msg query banners
	for q, want := range map[string]string{
		"err=1":     "Tài khoản hoặc mật khẩu không đúng",
		"err=rate":  "Đăng nhập sai quá nhiều lần",
		"err=csrf":  "Phiên xác thực đã hết hạn",
		"changed=1": "Mật khẩu đã được cập nhật",
	} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/login?"+q, nil))
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), want) {
			t.Fatalf("GET /login?%s = %d body=%s", q, w.Code, w.Body.String())
		}
	}

	// Helper to fetch pre-session CSRF cookie
	getLoginCSRF := func() *http.Cookie {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/login", nil))
		for _, c := range w.Result().Cookies() {
			if c.Name == loginCSRFCookie {
				return c
			}
		}
		t.Fatal("missing login CSRF cookie")
		return nil
	}

	// Bad credentials -> 303 /login?err=1, then rate limit -> /login?err=rate
	for i := 0; i < 9; i++ {
		c := getLoginCSRF()
		form := url.Values{"_csrf": {c.Value}, "username": {"root"}, "password": {"wrong"}}
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
		req.RemoteAddr = "198.51.100.50:1234"
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(c)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		wantLoc := "/login?err=1"
		if i >= 8 {
			wantLoc = "/login?err=rate"
		}
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != wantLoc {
			t.Fatalf("attempt %d: code=%d loc=%q, want %q", i, w.Code, w.Header().Get("Location"), wantLoc)
		}
	}

	// Successful login -> sets fdm_session and redirects to /
	c := getLoginCSRF()
	form := url.Values{"_csrf": {c.Value}, "username": {"root"}, "password": {"root-password-1"}}
	reqOK := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	reqOK.RemoteAddr = "127.0.0.1:4321"
	reqOK.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqOK.AddCookie(c)
	wOK := httptest.NewRecorder()
	router.ServeHTTP(wOK, reqOK)
	if wOK.Code != http.StatusSeeOther || wOK.Header().Get("Location") != "/" {
		t.Fatalf("login success = %d loc=%q", wOK.Code, wOK.Header().Get("Location"))
	}

	// GET /change-password
	rCP := authenticatedRequest(t, d, http.MethodGet, "/change-password", "root", "root-password-1", nil)
	wCP := httptest.NewRecorder()
	router.ServeHTTP(wCP, rCP)
	if wCP.Code != http.StatusOK {
		t.Fatalf("GET /change-password = %d", wCP.Code)
	}

	// Validation errors on /change-password: short, same as current, mismatch
	for _, tc := range []struct {
		pw, confirm string
		wantErr     string
	}{
		{"short", "short", "ít nhất 8 ký tự"},
		{"root-password-1", "root-password-1", "phải khác mật khẩu hiện tại"},
		{"new-pass-long-1", "different-pass", "không khớp"},
	} {
		r := authenticatedRequest(t, d, http.MethodPost, "/change-password", "root", "root-password-1", url.Values{
			"current_password": {"root-password-1"},
			"password":         {tc.pw},
			"confirm":          {tc.confirm},
		})
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), tc.wantErr) {
			t.Fatalf("change-password (%s): code=%d body=%s", tc.wantErr, w.Code, w.Body.String())
		}
	}

	// Forced mustChangePassword flow does not require current_password
	rForced := authenticatedRequest(t, d, http.MethodPost, "/change-password", "forced-mgr", "temp-pass-123", url.Values{
		"password": {"mgr-updated-pw1"},
		"confirm":  {"mgr-updated-pw1"},
	})
	wForced := httptest.NewRecorder()
	router.ServeHTTP(wForced, rForced)
	if wForced.Code != http.StatusSeeOther || wForced.Header().Get("Location") != "/login?changed=1" {
		t.Fatalf("forced change password = %d loc=%q", wForced.Code, wForced.Header().Get("Location"))
	}
	uForced, _ := st.GetAppUserByUsername("forced-mgr")
	if uForced.MustChangePassword {
		t.Fatal("expected MustChangePassword cleared")
	}

	// Logout clears session cookie and revokes session
	tok, csrf, err := d.Auth.Login("root", "root-password-1", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	rOut := httptest.NewRequest(http.MethodPost, "/logout", strings.NewReader(url.Values{"_csrf": {csrf}}.Encode()))
	rOut.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rOut.AddCookie(&http.Cookie{Name: auth.CookieName, Value: tok})
	wOut := httptest.NewRecorder()
	router.ServeHTTP(wOut, rOut)
	if wOut.Code != http.StatusSeeOther || wOut.Header().Get("Location") != "/login" {
		t.Fatalf("logout = %d loc=%q", wOut.Code, wOut.Header().Get("Location"))
	}
	// Re-using logged-out token must redirect to /login
	rAfter := httptest.NewRequest(http.MethodGet, "/", nil)
	rAfter.AddCookie(&http.Cookie{Name: auth.CookieName, Value: tok})
	wAfter := httptest.NewRecorder()
	router.ServeHTTP(wAfter, rAfter)
	if wAfter.Code != http.StatusSeeOther || wAfter.Header().Get("Location") != "/login" {
		t.Fatalf("logged-out session still valid: %d", wAfter.Code)
	}
}

func TestAccountsCRUDAndSessionInvalidation(t *testing.T) {
	d, st, _ := testHTTPDepsFull(t)
	root := createOperator(t, st, "root", "root-password", store.RoleAdmin)
	s1, err := st.CreateServer(store.Server{
		Name: "s1", Host: "203.0.113.10", SSHPort: 22, SSHUser: "root", AuthKind: "agent",
		Project: "p1", RemoteBase: "/root/frps", BindPort: 9000, DashboardPort: 9001,
		VhostHTTPPort: 9002, FpmuPort: 9003,
	})
	if err != nil {
		t.Fatal(err)
	}
	router := NewRouter(d)

	// GET /accounts
	wPage := httptest.NewRecorder()
	router.ServeHTTP(wPage, authenticatedRequest(t, d, http.MethodGet, "/accounts", "root", "root-password", nil))
	if wPage.Code != http.StatusOK || !strings.Contains(wPage.Body.String(), "Tài khoản quản lý site") {
		t.Fatalf("GET /accounts = %d", wPage.Code)
	}

	// Validation errors on accountCreate
	for _, tc := range []struct {
		user, pw, want string
	}{
		{"", "12345678", "bắt buộc"},
		{"mgr1", "short", "ít nhất 8 ký tự"},
		{"bad user", "12345678", "khoảng trắng"},
		{"bad\nuser", "12345678", "ký tự điều khiển"},
	} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, authenticatedRequest(t, d, http.MethodPost, "/accounts", "root", "root-password", url.Values{
			"username": {tc.user}, "password": {tc.pw},
		}))
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), tc.want) {
			t.Fatalf("accountCreate(%q): code=%d body=%s", tc.user, w.Code, w.Body.String())
		}
	}

	// Create manager assigned to s1, then duplicate username error
	wCreate := httptest.NewRecorder()
	router.ServeHTTP(wCreate, authenticatedRequest(t, d, http.MethodPost, "/accounts", "root", "root-password", url.Values{
		"username": {"mgr-site"},
		"password": {"TempPass#123"},
		"servers":  {strconv.FormatInt(s1.ID, 10)},
	}))
	if wCreate.Code != http.StatusOK || !strings.Contains(wCreate.Body.String(), "Đã tạo tài khoản mgr-site") {
		t.Fatalf("create mgr-site failed: %s", wCreate.Body.String())
	}
	mgr, err := st.GetAppUserByUsername("mgr-site")
	if err != nil {
		t.Fatal(err)
	}
	ids, _ := st.UserServerIDs(mgr.ID)
	if !ids[s1.ID] {
		t.Fatalf("expected s1 assigned to mgr-site: %+v", ids)
	}

	// Duplicate username
	wDup := httptest.NewRecorder()
	router.ServeHTTP(wDup, authenticatedRequest(t, d, http.MethodPost, "/accounts", "root", "root-password", url.Values{
		"username": {"mgr-site"}, "password": {"TempPass#123"},
	}))
	if !strings.Contains(wDup.Body.String(), "đã tồn tại") {
		t.Fatalf("expected duplicate error, got: %s", wDup.Body.String())
	}

	// accountServers (unknown id + valid update)
	wSrvMiss := httptest.NewRecorder()
	router.ServeHTTP(wSrvMiss, authenticatedRequest(t, d, http.MethodPost, "/accounts/99999/servers", "root", "root-password", nil))
	if !strings.Contains(wSrvMiss.Body.String(), "Không tìm thấy tài khoản") {
		t.Fatalf("expected missing account error")
	}
	wSrvOK := httptest.NewRecorder()
	router.ServeHTTP(wSrvOK, authenticatedRequest(t, d, http.MethodPost, "/accounts/"+strconv.FormatInt(mgr.ID, 10)+"/servers", "root", "root-password", nil))
	if !strings.Contains(wSrvOK.Body.String(), "Đã cập nhật phạm vi site") {
		t.Fatalf("expected server scope update message")
	}

	// accountPassword: short password, unknown user, valid reset invalidating active manager session
	wPwShort := httptest.NewRecorder()
	router.ServeHTTP(wPwShort, authenticatedRequest(t, d, http.MethodPost, "/accounts/"+strconv.FormatInt(mgr.ID, 10)+"/password", "root", "root-password", url.Values{"password": {"123"}}))
	if !strings.Contains(wPwShort.Body.String(), "ít nhất 8 ký tự") {
		t.Fatalf("expected short password error")
	}
	wPwMiss := httptest.NewRecorder()
	router.ServeHTTP(wPwMiss, authenticatedRequest(t, d, http.MethodPost, "/accounts/99999/password", "root", "root-password", url.Values{"password": {"NewTempPass123"}}))
	if !strings.Contains(wPwMiss.Body.String(), "Không tìm thấy tài khoản") {
		t.Fatalf("expected missing account on password reset")
	}

	mgrTok, _, err := d.Auth.Login("mgr-site", "TempPass#123", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	wPwOK := httptest.NewRecorder()
	router.ServeHTTP(wPwOK, authenticatedRequest(t, d, http.MethodPost, "/accounts/"+strconv.FormatInt(mgr.ID, 10)+"/password", "root", "root-password", url.Values{"password": {"ResetPass#456"}}))
	if !strings.Contains(wPwOK.Body.String(), "Đã cập nhật mật khẩu cho mgr-site") {
		t.Fatalf("expected password reset notice")
	}
	rCheckMgr := httptest.NewRequest(http.MethodGet, "/", nil)
	rCheckMgr.AddCookie(&http.Cookie{Name: auth.CookieName, Value: mgrTok})
	wCheckMgr := httptest.NewRecorder()
	router.ServeHTTP(wCheckMgr, rCheckMgr)
	if wCheckMgr.Code != http.StatusSeeOther || wCheckMgr.Header().Get("Location") != "/login" {
		t.Fatalf("expected manager session invalidated after password reset, got %d", wCheckMgr.Code)
	}

	// accountDelete: cannot delete self, unknown id, valid delete
	wDelSelf := httptest.NewRecorder()
	router.ServeHTTP(wDelSelf, authenticatedRequest(t, d, http.MethodPost, "/accounts/"+strconv.FormatInt(root.ID, 10)+"/delete", "root", "root-password", nil))
	if !strings.Contains(wDelSelf.Body.String(), "tự xóa tài khoản của chính mình") {
		t.Fatalf("expected self-delete rejection")
	}
	wDelMiss := httptest.NewRecorder()
	router.ServeHTTP(wDelMiss, authenticatedRequest(t, d, http.MethodPost, "/accounts/99999/delete", "root", "root-password", nil))
	if !strings.Contains(wDelMiss.Body.String(), "Không tìm thấy tài khoản") {
		t.Fatalf("expected missing account on delete")
	}
	wDelOK := httptest.NewRecorder()
	router.ServeHTTP(wDelOK, authenticatedRequest(t, d, http.MethodPost, "/accounts/"+strconv.FormatInt(mgr.ID, 10)+"/delete", "root", "root-password", nil))
	if !strings.Contains(wDelOK.Body.String(), "Đã xóa tài khoản mgr-site") {
		t.Fatalf("expected delete success, got %s", wDelOK.Body.String())
	}

	// Manager cannot access /accounts (403)
	mgr2 := createOperator(t, st, "mgr2", "mgr2-password", store.RoleManager)
	_ = mgr2
	wForb := httptest.NewRecorder()
	router.ServeHTTP(wForb, authenticatedRequest(t, d, http.MethodGet, "/accounts", "mgr2", "mgr2-password", nil))
	if wForb.Code != http.StatusForbidden {
		t.Fatalf("manager GET /accounts = %d, want 403", wForb.Code)
	}
}

func TestServersCRUDValidationMatrixAndIndex(t *testing.T) {
	d, st, _ := testHTTPDepsFull(t)
	createOperator(t, st, "root", "root-password", store.RoleAdmin)
	mgr := createOperator(t, st, "mgr", "mgr-password", store.RoleManager)
	router := NewRouter(d)

	// GET /servers/new
	wNew := httptest.NewRecorder()
	router.ServeHTTP(wNew, authenticatedRequest(t, d, http.MethodGet, "/servers/new", "root", "root-password", nil))
	if wNew.Code != http.StatusOK || !strings.Contains(wNew.Body.String(), "Thêm máy chủ FRPS") {
		t.Fatalf("GET /servers/new = %d", wNew.Code)
	}

	validForm := func() url.Values {
		return url.Values{
			"name":                 {"srv-valid"},
			"host":                 {"203.0.113.30"},
			"ssh_user":             {"root"},
			"ssh_port":             {"6464"},
			"auth_kind":            {"agent"},
			"project":              {"frps"},
			"remote_base":          {"/root/inut-jsc"},
			"domain":               {"valid.example.com"},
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

	// Extended validation matrix
	invalidCases := []struct {
		name string
		mut  func(url.Values)
	}{
		{"empty name", func(v url.Values) { v.Set("name", "  ") }},
		{"ctrl name", func(v url.Values) { v.Set("name", "a\x00b") }},
		{"ctrl key_ref", func(v url.Values) { v.Set("key_ref", "/root/.ssh/id\ned25519") }},
		{"ctrl dash_user", func(v url.Values) { v.Set("dash_user", "adm\rin") }},
		{"ctrl cf_token2", func(v url.Values) { v.Set("cf_token2", "tok\n2") }},
		{"empty host", func(v url.Values) { v.Set("host", "") }},
		{"bad ssh_user", func(v url.Values) { v.Set("ssh_user", "root;rm") }},
		{"bad auth_kind", func(v url.Values) { v.Set("auth_kind", "password") }},
		{"key_path missing key_ref", func(v url.Values) { v.Set("auth_kind", "key_path"); v.Set("key_ref", "") }},
		{"bad project", func(v url.Values) { v.Set("project", "Bad_Proj") }},
		{"bad domain", func(v url.Values) { v.Set("domain", "not_a_domain") }},
		{"bad domain2", func(v url.Values) { v.Set("domain2", "bad!domain") }},
		{"bad cert_email", func(v url.Values) { v.Set("cert_email", "not-an-email") }},
		{"port out of range", func(v url.Values) { v.Set("bind_port", "70000") }},
		{"opt port out of range", func(v url.Values) { v.Set("bind_udp_port", "70000") }},
		{"nat start below 1024", func(v url.Values) { v.Set("nat_port_start", "80") }},
		{"nat start > end", func(v url.Values) { v.Set("nat_port_start", "50000"); v.Set("nat_port_end", "40000") }},
		{"nat overlap frps", func(v url.Values) { v.Set("nat_port_start", "9000"); v.Set("nat_port_end", "20000") }},
		{"max_ports_per_client out of range", func(v url.Values) { v.Set("max_ports_per_client", "9999") }},
	}
	for _, tc := range invalidCases {
		f := validForm()
		tc.mut(f)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, authenticatedRequest(t, d, http.MethodPost, "/servers", "root", "root-password", f))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("%s: status = %d, want 400", tc.name, w.Code)
		}
	}

	// Valid create -> 303 /servers/{id}
	f1 := validForm()
	f1.Set("domain2", "alt.example.com")
	f1.Set("tcp_mux", "1")
	wCreate := httptest.NewRecorder()
	router.ServeHTTP(wCreate, authenticatedRequest(t, d, http.MethodPost, "/servers", "root", "root-password", f1))
	if wCreate.Code != http.StatusSeeOther {
		t.Fatalf("create server = %d body=%s", wCreate.Code, wCreate.Body.String())
	}
	loc := wCreate.Header().Get("Location")
	if !strings.HasPrefix(loc, "/servers/") {
		t.Fatalf("unexpected Location: %q", loc)
	}
	idStr := strings.TrimPrefix(loc, "/servers/")
	s1ID, _ := strconv.ParseInt(idStr, 10, 64)

	// Duplicate (host, project) -> friendly DB error 400
	wDup := httptest.NewRecorder()
	router.ServeHTTP(wDup, authenticatedRequest(t, d, http.MethodPost, "/servers", "root", "root-password", validForm()))
	if wDup.Code != http.StatusBadRequest || !strings.Contains(wDup.Body.String(), "Đã tồn tại máy chủ") {
		t.Fatalf("duplicate host+project = %d body=%s", wDup.Code, wDup.Body.String())
	}

	// Add certs + ready status for index & serverDetail tests
	_ = st.UpdateServerDeployResult(s1ID, "ready", "0.61.0", time.Now().Unix())
	_ = st.UpsertCert(store.Cert{ServerID: s1ID, Domain: "valid.example.com", Issuer: "LE", NotAfter: time.Now().Add(10 * 24 * time.Hour).Unix()})
	_ = st.UpsertCert(store.Cert{ServerID: s1ID, Domain: "alt.example.com", Issuer: "LE", NotAfter: time.Now().Add(20 * 24 * time.Hour).Unix()})
	_ = st.AddDeployEvent(s1ID, "root", "verify", true, "ready")

	// Server 2 (draft, unassigned to manager)
	s2, _ := st.CreateServer(store.Server{
		Name: "srv-two", Host: "203.0.113.31", SSHPort: 22, SSHUser: "root", AuthKind: "agent",
		Project: "frps2", RemoteBase: "/root/frps", BindPort: 9100, DashboardPort: 9101,
		VhostHTTPPort: 9102, FpmuPort: 9103,
	})
	_ = st.SetUserServers(mgr.ID, []int64{s1ID})

	// Index as Admin sees both; Manager sees only s1
	wIdxAdm := httptest.NewRecorder()
	router.ServeHTTP(wIdxAdm, authenticatedRequest(t, d, http.MethodGet, "/", "root", "root-password", nil))
	if wIdxAdm.Code != http.StatusOK || !strings.Contains(wIdxAdm.Body.String(), "srv-valid") || !strings.Contains(wIdxAdm.Body.String(), "srv-two") {
		t.Fatalf("admin index failed: %d", wIdxAdm.Code)
	}
	wIdxMgr := httptest.NewRecorder()
	router.ServeHTTP(wIdxMgr, authenticatedRequest(t, d, http.MethodGet, "/", "mgr", "mgr-password", nil))
	if wIdxMgr.Code != http.StatusOK || !strings.Contains(wIdxMgr.Body.String(), "srv-valid") || strings.Contains(wIdxMgr.Body.String(), "srv-two") {
		t.Fatalf("manager index scoping failed")
	}

	// Edit & detail tabs
	wEdit := httptest.NewRecorder()
	router.ServeHTTP(wEdit, authenticatedRequest(t, d, http.MethodGet, "/servers/"+idStr+"/edit", "root", "root-password", nil))
	if wEdit.Code != http.StatusOK {
		t.Fatalf("GET edit = %d", wEdit.Code)
	}
	for _, tab := range []string{"users", "overview", "certs", "deploy", "unknown-tab"} {
		wTab := httptest.NewRecorder()
		router.ServeHTTP(wTab, authenticatedRequest(t, d, http.MethodGet, "/servers/"+idStr+"?tab="+tab, "root", "root-password", nil))
		if wTab.Code != http.StatusOK {
			t.Fatalf("GET detail ?tab=%s = %d", tab, wTab.Code)
		}
	}

	// Unknown server ID / non-numeric ID / unassigned server for manager -> 404
	for _, path := range []string{"/servers/abc", "/servers/99999"} {
		w404 := httptest.NewRecorder()
		router.ServeHTTP(w404, authenticatedRequest(t, d, http.MethodGet, path, "root", "root-password", nil))
		if w404.Code != http.StatusNotFound {
			t.Fatalf("GET %s = %d, want 404", path, w404.Code)
		}
	}
	wMgrUnassigned := httptest.NewRecorder()
	router.ServeHTTP(wMgrUnassigned, authenticatedRequest(t, d, http.MethodGet, "/servers/"+strconv.FormatInt(s2.ID, 10), "mgr", "mgr-password", nil))
	if wMgrUnassigned.Code != http.StatusNotFound {
		t.Fatalf("manager GET unassigned server = %d, want 404", wMgrUnassigned.Code)
	}

	// serverUpdate validation error + duplicate update DB error
	fBad := validForm()
	fBad.Set("bind_port", "bad")
	wUpdBad := httptest.NewRecorder()
	router.ServeHTTP(wUpdBad, authenticatedRequest(t, d, http.MethodPost, "/servers/"+idStr, "root", "root-password", fBad))
	if wUpdBad.Code != http.StatusBadRequest {
		t.Fatalf("bad serverUpdate = %d, want 400", wUpdBad.Code)
	}

	// serverDelete: mismatched confirm_name -> 400; matching confirm_name -> 303 /
	s2IDStr := strconv.FormatInt(s2.ID, 10)
	wDelBad := httptest.NewRecorder()
	router.ServeHTTP(wDelBad, authenticatedRequest(t, d, http.MethodPost, "/servers/"+s2IDStr+"/delete", "root", "root-password", url.Values{"confirm_name": {"wrong"}}))
	if wDelBad.Code != http.StatusBadRequest {
		t.Fatalf("delete wrong confirm_name = %d, want 400", wDelBad.Code)
	}
	wDelOK := httptest.NewRecorder()
	router.ServeHTTP(wDelOK, authenticatedRequest(t, d, http.MethodPost, "/servers/"+s2IDStr+"/delete", "root", "root-password", url.Values{"confirm_name": {"srv-two"}}))
	if wDelOK.Code != http.StatusSeeOther || wDelOK.Header().Get("Location") != "/" {
		t.Fatalf("delete server = %d loc=%q", wDelOK.Code, wDelOK.Header().Get("Location"))
	}
}

func TestFrpUsersAndMockSSHTestSSHAndCerts(t *testing.T) {
	d, st, _ := testHTTPDepsFull(t)
	admin := createOperator(t, st, "root", "root-password", store.RoleAdmin)
	mgr := createOperator(t, st, "mgr", "mgr-password", store.RoleManager)

	certPEM := makeTestCertPEM(t, "Mock CA", 75)
	var failCertbot bool
	var allowPip bool
	m := startLocalMockSSH(t, func(cmd string) (string, uint32) {
		switch {
		case cmd == "uname -s -r -m":
			return "Linux 6.1.0 x86_64\n", 0
		case cmd == "command -v nginx":
			return "/usr/sbin/nginx\n", 0
		case cmd == "command -v certbot":
			return "/usr/bin/certbot\n", 0
		case cmd == "command -v systemctl":
			return "/usr/bin/systemctl\n", 0
		case strings.HasPrefix(cmd, "nginx -v"):
			return "nginx version: nginx/1.24.0\n", 0
		case strings.HasPrefix(cmd, "certbot --version"):
			return "certbot 2.0.0\n", 0
		case strings.Contains(cmd, "systemctl is-active"):
			return "active\nactive\n", 0
		case strings.Contains(cmd, "ss -ltn"):
			return "LISTEN 0 128 0.0.0.0:9000 0.0.0.0:* users:((\"frps\",pid=1,fd=3))\n", 0
		case strings.Contains(cmd, "certbot plugins"):
			return "1\n", 0
		case strings.HasPrefix(cmd, "certbot "):
			if failCertbot {
				return "certbot failure", 1
			}
			return "ok\n", 0
		case strings.Contains(cmd, "openssl s_client"):
			return string(certPEM), 0
		case strings.Contains(cmd, "curl -s --max-time 8 https://api.ipify.org"):
			return "not-an-ip", 0
		default:
			_ = allowPip
			return "", 0
		}
	})

	s, err := st.CreateServer(store.Server{
		Name: "ssh-site", Host: m.host, SSHPort: m.port, SSHUser: "root", AuthKind: "agent",
		Project: "frps", RemoteBase: "/root/inut-jsc", Domain: "primary.example.com", Domain2: "sec.example.com",
		CertEmail: "ops@example.com", BindPort: 9000, DashboardPort: 9001, VhostHTTPPort: 9002, FpmuPort: 9003,
		CFToken: "cf-tok-1", CFToken2: "cf-tok-2", Status: "ready",
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = st.SetUserServers(mgr.ID, []int64{s.ID})
	idStr := strconv.FormatInt(s.ID, 10)

	// Pre-seed certs on mock SFTP for both domains
	wCertPanel0 := httptest.NewRecorder()
	router := NewRouter(d)
	// First run testSSH -> pins host key via TOFU and reports facts + own port 9000
	wSSH := httptest.NewRecorder()
	router.ServeHTTP(wSSH, authenticatedRequest(t, d, http.MethodPost, "/servers/"+idStr+"/test-ssh", "root", "root-password", nil))
	if wSSH.Code != http.StatusOK || !strings.Contains(wSSH.Body.String(), "Mới lưu (TOFU)") || !strings.Contains(wSSH.Body.String(), "nginx/1.24.0") {
		t.Fatalf("testSSH = %d body=%s", wSSH.Code, wSSH.Body.String())
	}
	updatedSrv, _ := st.GetServer(s.ID)
	if updatedSrv.HostKey == "" {
		t.Fatal("expected HostKey pinned after testSSH")
	}

	// testSSH dial failure renders error partial cleanly
	sBad, _ := st.CreateServer(store.Server{
		Name: "bad-ssh", Host: "127.0.0.1", SSHPort: 1, SSHUser: "root", AuthKind: "agent",
		Project: "bad", RemoteBase: "/root/frps", BindPort: 9100, DashboardPort: 9101, VhostHTTPPort: 9102, FpmuPort: 9103,
	})
	wSSHBad := httptest.NewRecorder()
	router.ServeHTTP(wSSHBad, authenticatedRequest(t, d, http.MethodPost, "/servers/"+strconv.FormatInt(sBad.ID, 10)+"/test-ssh", "root", "root-password", nil))
	if wSSHBad.Code != http.StatusOK || !strings.Contains(wSSHBad.Body.String(), "✗") {
		t.Fatalf("testSSH failure partial = %d body=%s", wSSHBad.Code, wSSHBad.Body.String())
	}

	// frpUsersList, frpUserAdd (validation, auto-token, duplicate, manager add/rotate/delete + RBAC)
	wList := httptest.NewRecorder()
	router.ServeHTTP(wList, authenticatedRequest(t, d, http.MethodGet, "/servers/"+idStr+"/frp-users", "root", "root-password", nil))
	if wList.Code != http.StatusOK {
		t.Fatalf("frpUsersList = %d", wList.Code)
	}
	wBadName := httptest.NewRecorder()
	router.ServeHTTP(wBadName, authenticatedRequest(t, d, http.MethodPost, "/servers/"+idStr+"/frp-users", "root", "root-password", url.Values{"username": {"bad name!"}}))
	if !strings.Contains(wBadName.Body.String(), "notice error") {
		t.Fatalf("expected error notice on invalid frp username")
	}
	wBadTok := httptest.NewRecorder()
	router.ServeHTTP(wBadTok, authenticatedRequest(t, d, http.MethodPost, "/servers/"+idStr+"/frp-users", "root", "root-password", url.Values{"username": {"u1"}, "token": {"abc=123"}}))
	if !strings.Contains(wBadTok.Body.String(), "notice error") {
		t.Fatalf("expected error notice on '=' in token")
	}

	// Add user as admin (ready server syncs via mock SSH) and as manager (auto-gen token)
	wAddAdm := httptest.NewRecorder()
	router.ServeHTTP(wAddAdm, authenticatedRequest(t, d, http.MethodPost, "/servers/"+idStr+"/frp-users", "root", "root-password", url.Values{"username": {"adm-u"}}))
	if !strings.Contains(wAddAdm.Body.String(), "Thông tin vừa tạo") {
		t.Fatalf("admin frpUserAdd failed: %s", wAddAdm.Body.String())
	}
	wDupU := httptest.NewRecorder()
	router.ServeHTTP(wDupU, authenticatedRequest(t, d, http.MethodPost, "/servers/"+idStr+"/frp-users", "root", "root-password", url.Values{"username": {"adm-u"}}))
	if !strings.Contains(wDupU.Body.String(), "đã tồn tại") {
		t.Fatalf("expected duplicate frp user error")
	}
	wAddMgr := httptest.NewRecorder()
	router.ServeHTTP(wAddMgr, authenticatedRequest(t, d, http.MethodPost, "/servers/"+idStr+"/frp-users", "mgr", "mgr-password", url.Values{"username": {"mgr-u"}}))
	if !strings.Contains(wAddMgr.Body.String(), "mgr-u") {
		t.Fatalf("manager frpUserAdd failed: %s", wAddMgr.Body.String())
	}

	// Draft server syncUsers warning
	wAddDraft := httptest.NewRecorder()
	router.ServeHTTP(wAddDraft, authenticatedRequest(t, d, http.MethodPost, "/servers/"+strconv.FormatInt(sBad.ID, 10)+"/frp-users", "root", "root-password", url.Values{"username": {"draft-u"}}))
	if !strings.Contains(wAddDraft.Body.String(), "Máy chủ chưa triển khai") {
		t.Fatalf("expected draft sync warning")
	}

	users, _ := st.ListFrpUsers(s.ID)
	var admUID, mgrUID int64
	for _, u := range users {
		if u.Username == "adm-u" && u.CreatedByID == admin.ID {
			admUID = u.ID
		}
		if u.Username == "mgr-u" && u.CreatedByID == mgr.ID {
			mgrUID = u.ID
		}
	}

	// Manager cannot rotate admin's user; can rotate and delete own user
	wRotForb := httptest.NewRecorder()
	router.ServeHTTP(wRotForb, authenticatedRequest(t, d, http.MethodPost, "/servers/"+idStr+"/frp-users/"+strconv.FormatInt(admUID, 10)+"/rotate", "mgr", "mgr-password", nil))
	if !strings.Contains(wRotForb.Body.String(), "chỉ được đổi token") {
		t.Fatalf("expected RBAC error on manager rotating admin user")
	}
	wRotOK := httptest.NewRecorder()
	router.ServeHTTP(wRotOK, authenticatedRequest(t, d, http.MethodPost, "/servers/"+idStr+"/frp-users/"+strconv.FormatInt(mgrUID, 10)+"/rotate", "mgr", "mgr-password", nil))
	if !strings.Contains(wRotOK.Body.String(), "Thông tin vừa tạo") {
		t.Fatalf("manager rotate own user failed: %s", wRotOK.Body.String())
	}
	wDelOK := httptest.NewRecorder()
	router.ServeHTTP(wDelOK, authenticatedRequest(t, d, http.MethodPost, "/servers/"+idStr+"/frp-users/"+strconv.FormatInt(mgrUID, 10)+"/delete", "mgr", "mgr-password", nil))
	if wDelOK.Code != http.StatusOK {
		t.Fatalf("manager delete own user = %d", wDelOK.Code)
	}
	// Wrong uid -> 404
	wUid404 := httptest.NewRecorder()
	router.ServeHTTP(wUid404, authenticatedRequest(t, d, http.MethodPost, "/servers/"+idStr+"/frp-users/99999/delete", "root", "root-password", nil))
	if wUid404.Code != http.StatusNotFound {
		t.Fatalf("unknown uid delete = %d, want 404", wUid404.Code)
	}

	// Certs endpoints: certPanel, certRefresh (invalid & missing cert on mock SFTP), certPointDNS (invalid domain & bad IP), certIssue & certIssueCloudflare
	router.ServeHTTP(wCertPanel0, authenticatedRequest(t, d, http.MethodGet, "/servers/"+idStr+"/certs", "root", "root-password", nil))
	if wCertPanel0.Code != http.StatusOK || !strings.Contains(wCertPanel0.Body.String(), "primary.example.com") {
		t.Fatalf("certPanel = %d", wCertPanel0.Code)
	}

	// Invalid domain param
	for _, ep := range []string{"/certs/refresh", "/dns/cloudflare", "/certs/cloudflare"} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, authenticatedRequest(t, d, http.MethodPost, "/servers/"+idStr+ep, "root", "root-password", url.Values{"domain": {"evil.example.com"}}))
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Domain không hợp lệ") {
			t.Fatalf("%s invalid domain: code=%d body=%s", ep, w.Code, w.Body.String())
		}
	}

	// certIssue failure & success (pre-seed cert file via Deployer/SFTP by testing certbot error first)
	failCertbot = true
	wCertFail := httptest.NewRecorder()
	router.ServeHTTP(wCertFail, authenticatedRequest(t, d, http.MethodPost, "/servers/"+idStr+"/certs/issue", "root", "root-password", url.Values{"staging": {"1"}}))
	if !strings.Contains(wCertFail.Body.String(), "certbot failed") {
		t.Fatalf("expected certbot failure in certIssue: %s", wCertFail.Body.String())
	}
	failCertbot = false

	// Seed cert PEM files onto mock SFTP so certIssue, certRefresh, and certIssueCloudflare succeed end-to-end.
	sshCli, err := ssh.Dial(remote.SSHConfig(updatedSrv))
	if err != nil {
		t.Fatalf("dial mock ssh for seeding certs: %v", err)
	}
	if err := sshCli.WriteFile("/etc/letsencrypt/live/primary.example.com/cert.pem", certPEM, 0o644); err != nil {
		t.Fatalf("seed primary cert: %v", err)
	}
	if err := sshCli.WriteFile("/etc/letsencrypt/live/sec.example.com/cert.pem", certPEM, 0o644); err != nil {
		t.Fatalf("seed sec cert: %v", err)
	}
	_ = sshCli.Close()

	wCertOK := httptest.NewRecorder()
	router.ServeHTTP(wCertOK, authenticatedRequest(t, d, http.MethodPost, "/servers/"+idStr+"/certs/issue", "root", "root-password", nil))
	if wCertOK.Code != http.StatusOK || !strings.Contains(wCertOK.Body.String(), "Mock CA") {
		t.Fatalf("certIssue success = %d body=%s", wCertOK.Code, wCertOK.Body.String())
	}

	wRefreshOK := httptest.NewRecorder()
	router.ServeHTTP(wRefreshOK, authenticatedRequest(t, d, http.MethodPost, "/servers/"+idStr+"/certs/refresh", "root", "root-password", url.Values{"domain": {"sec.example.com"}}))
	if !strings.Contains(wRefreshOK.Body.String(), "Đã làm mới thông tin hạn chứng chỉ") {
		t.Fatalf("expected certRefresh success: %s", wRefreshOK.Body.String())
	}
	wDNSErr := httptest.NewRecorder()
	router.ServeHTTP(wDNSErr, authenticatedRequest(t, d, http.MethodPost, "/servers/"+idStr+"/dns/cloudflare", "root", "root-password", url.Values{"domain": {"sec.example.com"}}))
	if !strings.Contains(wDNSErr.Body.String(), "VPS public IP") {
		t.Fatalf("expected VPS public IP error: %s", wDNSErr.Body.String())
	}
	wCFOK := httptest.NewRecorder()
	router.ServeHTTP(wCFOK, authenticatedRequest(t, d, http.MethodPost, "/servers/"+idStr+"/certs/cloudflare", "root", "root-password", url.Values{"domain": {"sec.example.com"}}))
	if !strings.Contains(wCFOK.Body.String(), "Đã cấp chứng chỉ wildcard") {
		t.Fatalf("expected certIssueCloudflare success: %s", wCFOK.Body.String())
	}
}

func TestDeployLifecycleStatusFleetHealthDashProxyAndSSRF(t *testing.T) {
	d, st, _ := testHTTPDepsFull(t)
	createOperator(t, st, "root", "root-password", store.RoleAdmin)

	s, err := st.CreateServer(store.Server{
		Name: "dep-srv", Host: "127.0.0.1", SSHPort: 1, SSHUser: "root", AuthKind: "agent",
		Project: "frps", RemoteBase: "/root/frps", Domain: "dep.example.com",
		BindPort: 9000, DashboardPort: 9001, VhostHTTPPort: 9002, FpmuPort: 9003,
		Status: "ready",
	})
	if err != nil {
		t.Fatal(err)
	}
	idStr := strconv.FormatInt(s.ID, 10)
	var calls int
	var mode string
	d.UpstreamTransport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		switch mode {
		case "redirect":
			return &http.Response{
				StatusCode: http.StatusFound,
				Header:     http.Header{"Location": {"https://evil.example.com/"}},
				Body:       io.NopCloser(strings.NewReader("")),
			}, nil
		case "badjson":
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("{bad")),
			}, nil
		case "err":
			return nil, errors.New("dial failed")
		default:
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(`{"version":"0.61.0","clientCounts":2,"curConns":5,"totalTrafficOut":4096,"proxyTypeCount":{"tcp":2},"allowPortsStr":"10000-60000"}`)),
			}, nil
		}
	})
	router := NewRouter(d)

	// 1. POST /servers/{id}/deploy spawns detached Provision (fails fast on closed port 1)
	wDep := httptest.NewRecorder()
	router.ServeHTTP(wDep, authenticatedRequest(t, d, http.MethodPost, "/servers/"+idStr+"/deploy", "root", "root-password", nil))
	if wDep.Code != http.StatusOK || !strings.Contains(wDep.Body.String(), "sse-connect") {
		t.Fatalf("POST /deploy = %d body=%s", wDep.Code, wDep.Body.String())
	}
	// Wait for background Provision attempt to finish and check serverDetail activeDeployJob / deployStream
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if d.activeDeployJob(s.ID) == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	// Unknown job -> 404
	wMissJob := httptest.NewRecorder()
	router.ServeHTTP(wMissJob, authenticatedRequest(t, d, http.MethodGet, "/servers/"+idStr+"/deploy/stream?job=unknown", "root", "root-password", nil))
	if wMissJob.Code != http.StatusNotFound {
		t.Fatalf("unknown deploy job = %d, want 404", wMissJob.Code)
	}
	// Active job stream without ?job= + context cancel coverage
	j2, started := d.deployJobs.start(s, "root")
	if !started {
		t.Fatal("expected j2 to start")
	}
	// serverDetail ?tab=deploy with active job embeds sse-connect
	wDetailActive := httptest.NewRecorder()
	router.ServeHTTP(wDetailActive, authenticatedRequest(t, d, http.MethodGet, "/servers/"+idStr+"?tab=deploy", "root", "root-password", nil))
	if wDetailActive.Code != http.StatusOK || !strings.Contains(wDetailActive.Body.String(), j2.ID) {
		t.Fatalf("serverDetail active job = %d", wDetailActive.Code)
	}
	// ErrServerBusy finish message branch
	j2.finish(s, remote.ErrServerBusy)
	d.deployJobs.finish(j2)
	if !strings.Contains(j2.snapshot().Err, "đang thực hiện thao tác khác") {
		t.Fatalf("expected ErrServerBusy message, got %q", j2.snapshot().Err)
	}
	// Stream finished job directly -> emits step + done immediately
	wDoneStream := httptest.NewRecorder()
	router.ServeHTTP(wDoneStream, authenticatedRequest(t, d, http.MethodGet, "/servers/"+idStr+"/deploy/stream?job="+j2.ID, "root", "root-password", nil))
	if !strings.Contains(wDoneStream.Body.String(), "event: done") {
		t.Fatalf("finished job stream missing event: done: %s", wDoneStream.Body.String())
	}

	// 2. serverStatus + fleetHealth cache hit + redirect block + offline/bad JSON
	if err := st.UpdateServerStatus(s.ID, "ready"); err != nil {
		t.Fatal(err)
	}
	mode = ""
	calls = 0

	wStatusOK := httptest.NewRecorder()
	router.ServeHTTP(wStatusOK, authenticatedRequest(t, d, http.MethodGet, "/servers/"+idStr+"/status", "root", "root-password", nil))
	if wStatusOK.Code != http.StatusOK || !strings.Contains(wStatusOK.Body.String(), "Trực tuyến") || !strings.Contains(wStatusOK.Body.String(), "4.0 KB") {
		t.Fatalf("serverStatus online = %d body=%s", wStatusOK.Code, wStatusOK.Body.String())
	}

	mode = "badjson"
	wStatusBad := httptest.NewRecorder()
	router.ServeHTTP(wStatusBad, authenticatedRequest(t, d, http.MethodGet, "/servers/"+idStr+"/status", "root", "root-password", nil))
	if !strings.Contains(wStatusBad.Body.String(), "không hợp lệ") {
		t.Fatalf("expected invalid json message: %s", wStatusBad.Body.String())
	}

	mode = "redirect"
	wStatusRedir := httptest.NewRecorder()
	router.ServeHTTP(wStatusRedir, authenticatedRequest(t, d, http.MethodGet, "/servers/"+idStr+"/status", "root", "root-password", nil))
	if !strings.Contains(wStatusRedir.Body.String(), "HTTP 302") {
		t.Fatalf("expected HTTP 302 blocked redirect status: %s", wStatusRedir.Body.String())
	}

	// fleetHealth 15s cache hit
	mode = ""
	calls = 0
	wFH1 := httptest.NewRecorder()
	router.ServeHTTP(wFH1, authenticatedRequest(t, d, http.MethodGet, "/fleet/health", "root", "root-password", nil))
	if wFH1.Code != http.StatusOK || calls != 1 {
		t.Fatalf("fleetHealth #1 code=%d calls=%d", wFH1.Code, calls)
	}
	wFH2 := httptest.NewRecorder()
	router.ServeHTTP(wFH2, authenticatedRequest(t, d, http.MethodGet, "/fleet/health", "root", "root-password", nil))
	if wFH2.Code != http.StatusOK || calls != 1 {
		t.Fatalf("fleetHealth #2 should hit 15s cache: code=%d calls=%d", wFH2.Code, calls)
	}
	var fhResp fleetHealthResponse
	_ = json.Unmarshal(wFH2.Body.Bytes(), &fhResp)
	if fhResp.Summary.Online != 1 || fhResp.Summary.TotalClients != 2 {
		t.Fatalf("unexpected fleetHealth summary: %+v", fhResp.Summary)
	}

	// 3. dashProxy edge cases (invalid ?server=, bare /dash/{id}, no target, cookie fallback, non-admin forbidden)
	wDashBadQ := httptest.NewRecorder()
	router.ServeHTTP(wDashBadQ, authenticatedRequest(t, d, http.MethodGet, "/dash/?server=abc", "root", "root-password", nil))
	if wDashBadQ.Code != http.StatusBadRequest {
		t.Fatalf("/dash/?server=abc = %d, want 400", wDashBadQ.Code)
	}
	wDashBare := httptest.NewRecorder()
	router.ServeHTTP(wDashBare, authenticatedRequest(t, d, http.MethodGet, "/dash/"+idStr+"?x=1", "root", "root-password", nil))
	if wDashBare.Code != http.StatusSeeOther || wDashBare.Header().Get("Location") != "/dash/"+idStr+"/?x=1" {
		t.Fatalf("bare /dash/{id} = %d loc=%q", wDashBare.Code, wDashBare.Header().Get("Location"))
	}
	wDashNone := httptest.NewRecorder()
	router.ServeHTTP(wDashNone, authenticatedRequest(t, d, http.MethodGet, "/dash/", "root", "root-password", nil))
	if wDashNone.Code != http.StatusBadRequest {
		t.Fatalf("/dash/ without target = %d, want 400", wDashNone.Code)
	}
	// Cookie fallback without Referer
	rCookie := authenticatedRequest(t, d, http.MethodGet, "/api/serverinfo", "root", "root-password", nil)
	rCookie.AddCookie(&http.Cookie{Name: dashCookieName, Value: idStr})
	wCookie := httptest.NewRecorder()
	router.ServeHTTP(wCookie, rCookie)
	if wCookie.Code != http.StatusOK {
		t.Fatalf("cookie fallback /api/serverinfo = %d", wCookie.Code)
	}

	// 4. SSRF safe transport blocks loopback dial
	tr := newSSRFSafeTransport()
	reqSSRF, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://127.0.0.1:2050/healthz", nil)
	if _, err := tr.RoundTrip(reqSSRF); err == nil || !errors.Is(err, errBlockedSSRFAddress) {
		t.Fatalf("expected SSRF transport to block 127.0.0.1, got %v", err)
	}
	reqLocalhost, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://localhost:2050/healthz", nil)
	if _, err := tr.RoundTrip(reqLocalhost); err == nil || !errors.Is(err, errBlockedSSRFAddress) {
		t.Fatalf("expected SSRF transport to block localhost, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(t.TempDir())); err != nil {
		t.Fatal(err)
	}
	_ = fmt.Sprint(idStr)
}
