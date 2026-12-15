package web

import (
	"bytes"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/ssh"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/store"
)

func TestTemplatesParseAndRenderAllPagesAndPartials(t *testing.T) {
	r, err := NewRenderer()
	if err != nil {
		t.Fatalf("parse templates: %v", err)
	}

	sampleSrv := store.Server{
		ID: 1, Name: "hn-01", Host: "203.0.113.10", SSHPort: 6464, SSHUser: "root",
		AuthKind: "agent", Project: "frps", RemoteBase: "/root/inut-jsc",
		Domain: "a.example.com", Domain2: "b.example.com",
		BindPort: 9000, DashboardPort: 9001, VhostHTTPPort: 9002, FpmuPort: 9003,
		NatPortStart: 10000, NatPortEnd: 60000, MaxPortsPerClient: 50,
		DashUser: "admin", DashPassword: "secret", FrpsVersion: "0.61.0",
		Status: "ready", LastDeployedAt: 1700000000,
	}

	pageCases := []struct {
		name string
		data any
	}{
		{"login.html", struct {
			User, CSRF, Err, Msg string
			IsAdmin, MustChange  bool
			Path                 string
			Data                 any
		}{CSRF: "tok", Msg: "ok", Err: "err"}},
		{"change_password.html", struct {
			User, CSRF, Err, Msg string
			IsAdmin, MustChange  bool
			Path                 string
			Data                 any
		}{User: "admin", CSRF: "tok", MustChange: false, Data: "error msg"}},
		{"change_password.html", struct {
			User, CSRF, Err, Msg string
			IsAdmin, MustChange  bool
			Path                 string
			Data                 any
		}{User: "mgr", CSRF: "tok", MustChange: true, Data: ""}},
		{"index.html", struct {
			User, CSRF, Err, Msg string
			IsAdmin, MustChange  bool
			Path                 string
			Data                 any
		}{
			User: "admin", IsAdmin: true, CSRF: "tok", Path: "/",
			Data: struct {
				Servers []struct {
					store.Server
					HasCert, HasCert2   bool
					CertDays, Cert2Days int
					FrpUserCount        int
				}
				Total, Ready, CertWarnings, Unprovisioned int
			}{
				Servers: []struct {
					store.Server
					HasCert, HasCert2   bool
					CertDays, Cert2Days int
					FrpUserCount        int
				}{{Server: sampleSrv, HasCert: true, CertDays: 20, HasCert2: true, Cert2Days: 80, FrpUserCount: 3}},
				Total: 1, Ready: 1, CertWarnings: 1,
			},
		}},
		{"server_form.html", struct {
			User, CSRF, Err, Msg string
			IsAdmin, MustChange  bool
			Path                 string
			Data                 any
		}{
			User: "admin", IsAdmin: true, CSRF: "tok", Path: "/servers/new",
			Data: struct {
				Server    store.Server
				IsNew     bool
				Err       string
				FieldErrs map[string]string
			}{Server: sampleSrv, IsNew: true, Err: "bad input", FieldErrs: map[string]string{"name": "invalid"}},
		}},
		{"accounts.html", struct {
			User, CSRF, Err, Msg string
			IsAdmin, MustChange  bool
			Path                 string
			Data                 any
		}{
			User: "admin", IsAdmin: true, CSRF: "tok", Path: "/accounts",
			Data: struct {
				Accounts []struct {
					store.AppUser
					ServerIDs map[int64]bool
				}
				Servers   []store.Server
				APIKeys   []store.APIKey
				NewAPIKey *struct {
					Name   string
					RawKey string
				}
				Err, Msg string
			}{
				Accounts: []struct {
					store.AppUser
					ServerIDs map[int64]bool
				}{
					{AppUser: store.AppUser{ID: 1, Username: "admin", Role: "admin"}},
					{AppUser: store.AppUser{ID: 2, Username: "mgr", Role: "manager"}, ServerIDs: map[int64]bool{1: true}},
				},
				Servers: []store.Server{sampleSrv},
				APIKeys: []store.APIKey{{ID: 1, Name: "inut-fk3u-plc", KeyPrefix: "fdm_ak_12345678", CreatedAt: 1700000000, LastUsedAt: 1700000100}},
				NewAPIKey: &struct {
					Name   string
					RawKey string
				}{Name: "inut-fk3u-plc", RawKey: "fdm_ak_0123456789abcdef"},
				Msg: "OK",
			},
		}},
	}

	for _, tab := range []string{"users", "overview", "certs", "deploy"} {
		pageCases = append(pageCases, struct {
			name string
			data any
		}{
			name: "server_detail.html",
			data: struct {
				User, CSRF, Err, Msg string
				IsAdmin, MustChange  bool
				Path                 string
				Data                 any
			}{
				User: "admin", IsAdmin: true, CSRF: "tok", Path: "/servers/1",
				Data: struct {
					Server       store.Server
					ActiveTab    string
					DeployEvents []store.DeployEvent
					ActiveJobID  string
				}{
					Server:       sampleSrv,
					ActiveTab:    tab,
					DeployEvents: []store.DeployEvent{{ID: 1, Actor: "admin", Phase: "verify", OK: true, Detail: "ok", CreatedAt: 1700000000}},
					ActiveJobID:  "job123",
				},
			},
		})
	}

	for _, pc := range pageCases {
		w := httptest.NewRecorder()
		if err := r.Render(w, pc.name, pc.data); err != nil {
			t.Fatalf("render page %s: %v", pc.name, err)
		}
		body := w.Body.String()
		assertNoInlineJS(t, pc.name, body)
	}

	partialCases := []struct {
		name string
		data any
	}{
		{"_status.html", struct {
			Online          bool
			Error           string
			Version         string
			ClientCounts    int64
			CurConns        int64
			ProxyTypeCounts map[string]int64
			AllowPorts      string
			TrafficOutHuman string
		}{Online: true, Version: "0.61.0", ClientCounts: 2, CurConns: 4, ProxyTypeCounts: map[string]int64{"tcp": 2}, AllowPorts: "10000-60000", TrafficOutHuman: "1.0 MB"}},
		{"_status.html", struct {
			Online          bool
			Error           string
			Version         string
			ClientCounts    int64
			CurConns        int64
			ProxyTypeCounts map[string]int64
			AllowPorts      string
			TrafficOutHuman string
		}{Online: false, Error: "offline"}},
		{"_testssh.html", struct {
			OK, NewlyPinned  bool
			Err, Fingerprint string
			Facts            ssh.Facts
			Conflicts        []struct {
				Port         int
				Role, Detail string
				Own          bool
			}
		}{OK: true, Fingerprint: "SHA256:abc", Facts: ssh.Facts{Uname: "Linux", HasNginx: true, HasCertbot: true, HasSystemd: true}}},
		{"_cert.html", struct {
			Server  store.Server
			Domains []struct {
				Domain         string
				Cert           *store.Cert
				HasCert, HasCF bool
				Primary        bool
			}
			IsAdmin  bool
			Err, Msg string
			CSRF     string
		}{
			Server:  sampleSrv,
			IsAdmin: true,
			CSRF:    "tok",
			Domains: []struct {
				Domain         string
				Cert           *store.Cert
				HasCert, HasCF bool
				Primary        bool
			}{{Domain: "a.example.com", Primary: true, HasCF: true, HasCert: true, Cert: &store.Cert{Issuer: "LE"}}},
		}},
		{"_frpusers.html", struct {
			Server     store.Server
			ServerAddr string
			Users      []struct {
				store.FrpUser
				Token     string
				CanManage bool
			}
			NewCred *struct {
				Username string
				Token    string
			}
			Err, SyncErr, CSRF string
			CurrentID          int64
		}{
			Server: sampleSrv, ServerAddr: "a.example.com", CSRF: "tok", CurrentID: 1,
			Users: []struct {
				store.FrpUser
				Token     string
				CanManage bool
			}{{FrpUser: store.FrpUser{ID: 1, Username: "cam1", CreatedByID: 1}, Token: "tok1", CanManage: true}},
		}},
		{"_deploy.html", struct {
			JobID, Err, BusyMsg      string
			Streaming, Running, Done bool
			Steps                    []struct {
				Phase  string
				OK     bool
				Detail string
			}
			Server store.Server
		}{JobID: "abc", Streaming: true, Running: true, Server: sampleSrv}},
		{"_deploy.html", struct {
			JobID, Err, BusyMsg      string
			Streaming, Running, Done bool
			Steps                    []struct {
				Phase  string
				OK     bool
				Detail string
			}
			Server store.Server
		}{
			JobID: "abc", Done: true, Server: sampleSrv,
			Steps: []struct {
				Phase  string
				OK     bool
				Detail string
			}{{Phase: "verify", OK: true, Detail: "ready"}},
		}},
	}

	for _, pt := range partialCases {
		var buf bytes.Buffer
		w := httptest.NewRecorder()
		if err := r.RenderPartial(w, pt.name, pt.data); err != nil {
			t.Fatalf("render partial %s: %v", pt.name, err)
		}
		_ = buf
		assertNoInlineJS(t, pt.name, w.Body.String())
	}
}

func assertNoInlineJS(t *testing.T, name, html string) {
	t.Helper()
	lower := strings.ToLower(html)
	for _, forbidden := range []string{"onclick=", "onsubmit=", "onchange=", "onload=", "hx-confirm="} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("%s rendered forbidden inline handler %q", name, forbidden)
		}
	}
}

func TestStaticHandler(t *testing.T) {
	h := StaticHandler()

	okPaths := []string{
		"/static/tailwind.css",
		"/static/htmx.min.js",
		"/static/modal.js",
		"/static/table.js",
		"/static/fleet.js",
		"/static/csrf.js",
		"/static/nav.js",
		"/static/sse.js",
		"/static/logo.png",
	}
	for _, p := range okPaths {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusOK || w.Body.Len() == 0 {
			t.Fatalf("GET %s: code=%d len=%d, want 200 non-empty", p, w.Code, w.Body.Len())
		}
	}

	// Removed font must return 404.
	req404 := httptest.NewRequest(http.MethodGet, "/static/LiberationSansNarrow-Regular.ttf", nil)
	w404 := httptest.NewRecorder()
	h.ServeHTTP(w404, req404)
	if w404.Code != http.StatusNotFound {
		t.Fatalf("GET removed font: code=%d, want 404", w404.Code)
	}
}

func TestTemplateFuncsAndRendererErrors(t *testing.T) {
	fm := funcs()

	hasPrefix := fm["hasPrefix"].(func(string, string) bool)
	if !hasPrefix("/servers/1", "/servers") || hasPrefix("/accounts", "/servers") {
		t.Fatal("hasPrefix mismatch")
	}

	formatTime := fm["formatTime"].(func(int64) string)
	if got := formatTime(0); got != "—" {
		t.Fatalf("formatTime(0) = %q, want —", got)
	}
	if got := formatTime(-5); got != "—" {
		t.Fatalf("formatTime(-5) = %q, want —", got)
	}
	ts := time.Date(2026, 3, 15, 10, 30, 0, 0, time.UTC).Unix() // 17:30 ICT (UTC+7)
	if got := formatTime(ts); got != "15/03/2026 17:30" {
		t.Fatalf("formatTime(UTC) = %q, want 15/03/2026 17:30", got)
	}

	statusLabel := fm["statusLabel"].(func(string) string)
	for in, want := range map[string]string{
		"ready":         "Sẵn sàng",
		"error":         "Lỗi",
		"unprovisioned": "Chưa triển khai",
		"draft":         "Chưa triển khai",
		"":              "Chưa triển khai",
		"provisioning":  "provisioning",
	} {
		if got := statusLabel(in); got != want {
			t.Fatalf("statusLabel(%q) = %q, want %q", in, got, want)
		}
	}

	fieldErr := fm["fieldErr"].(func(map[string]string, string) string)
	if got := fieldErr(nil, "name"); got != "" {
		t.Fatalf("fieldErr(nil) = %q, want empty", got)
	}
	if got := fieldErr(map[string]string{"name": "bad"}, "name"); got != "bad" {
		t.Fatalf("fieldErr(hit) = %q, want bad", got)
	}
	if got := fieldErr(map[string]string{"name": "bad"}, "host"); got != "" {
		t.Fatalf("fieldErr(miss) = %q, want empty", got)
	}

	minInt := fm["minInt"].(func(int, int) int)
	if minInt(3, 5) != 3 || minInt(7, 2) != 2 || minInt(4, 4) != 4 {
		t.Fatal("minInt mismatch")
	}

	r, err := NewRenderer()
	if err != nil {
		t.Fatalf("NewRenderer: %v", err)
	}
	if err := r.Render(httptest.NewRecorder(), "nonexistent.html", nil); err == nil {
		t.Fatal("expected error for unknown page")
	}
	if err := r.RenderPartial(httptest.NewRecorder(), "_nonexistent.html", nil); err == nil {
		t.Fatal("expected error for unknown partial")
	}
	var buf bytes.Buffer
	if err := r.RenderPartialTo(&buf, "_status.html", struct {
		Online          bool
		Error           string
		Version         string
		ClientCounts    int64
		CurConns        int64
		ProxyTypeCounts map[string]int64
		AllowPorts      string
		TrafficOutHuman string
	}{Online: false, Error: "down"}); err != nil {
		t.Fatalf("RenderPartialTo valid: %v", err)
	}
	if err := r.RenderPartialTo(&buf, "_missing.html", nil); err == nil {
		t.Fatal("expected error for RenderPartialTo unknown partial")
	}
}

func TestEmbeddedTemplatesHaveNoInlineJSHandlers(t *testing.T) {
	inlineEventRe := regexp.MustCompile(`(?i)\bon[a-z]+\s*=`)
	hxConfirmRe := regexp.MustCompile(`(?i)\bhx-confirm\s*=`)

	entries, err := fs.Glob(templatesFS, "templates/*.html")
	if err != nil {
		t.Fatalf("glob templates: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("expected embedded templates")
	}
	for _, f := range entries {
		raw, err := templatesFS.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		name := path.Base(f)
		if m := inlineEventRe.FindString(string(raw)); m != "" {
			t.Fatalf("template %s contains forbidden inline JS attribute %q (violates CSP script-src 'self')", name, m)
		}
		if m := hxConfirmRe.FindString(string(raw)); m != "" {
			t.Fatalf("template %s contains forbidden %q", name, m)
		}
	}
}
