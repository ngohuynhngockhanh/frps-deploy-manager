package httpapi

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/store"
)

func apiRequest(method, target, apiKey, body string) *http.Request {
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, bodyReader)
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	if body != "" && strings.HasPrefix(strings.TrimSpace(body), "{") {
		req.Header.Set("Content-Type", "application/json")
	}
	return req
}

func TestAPIv1EndToEndWithAdminKeyAndManagerSession(t *testing.T) {
	d, st, _ := testHTTPDepsFull(t)
	admin := createOperator(t, st, "root", "root-password", store.RoleAdmin)
	mgr := createOperator(t, st, "mgr", "mgr-password", store.RoleManager)

	_, rawKey, err := d.Store.CreateAPIKey("inut-fk3u-plc", admin.ID)
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}

	srvReady, err := st.CreateServer(store.Server{
		Name: "inut-jsc-frp", Host: "77.88.206.19", SSHPort: 6464, SSHUser: "root", AuthKind: "agent",
		Project: "frps", RemoteBase: "/root/inut-jsc", Domain: "p2p.inut.io.vn", Domain2: "alt.inut.io.vn",
		BindPort: 7008, DashboardPort: 9001, VhostHTTPPort: 9002, FpmuPort: 9003,
		NatPortStart: 10000, NatPortEnd: 60000, MaxPortsPerClient: 50,
		DashUser: "dashuser", DashPassword: "dash-secret-value",
		CFToken: "cf-secret-value", Status: "ready", FrpsVersion: "0.61.0",
	})
	if err != nil {
		t.Fatalf("CreateServer ready: %v", err)
	}
	err = st.UpsertCert(store.Cert{
		ServerID: srvReady.ID,
		Domain:   srvReady.Domain,
		Issuer:   "Let's Encrypt",
		NotAfter: time.Now().Add(60 * 24 * time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("UpsertCert: %v", err)
	}

	srvDraft, err := st.CreateServer(store.Server{
		Name: "draft-srv", Host: "203.0.113.50", SSHPort: 22, SSHUser: "root", AuthKind: "agent",
		Project: "frps", RemoteBase: "/root/inut-jsc", Domain: "draft.example.com",
		BindPort: 9000, DashboardPort: 9001, VhostHTTPPort: 9002, FpmuPort: 9003,
		Status: "unprovisioned",
	})
	if err != nil {
		t.Fatalf("CreateServer draft: %v", err)
	}
	_ = st.SetUserServers(mgr.ID, []int64{srvReady.ID})

	d.UpstreamTransport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/api/serverinfo":
			body := `{"version":"0.61.0","clientCounts":5,"curConns":12,"totalTrafficIn":1024,"totalTrafficOut":4096,"proxyTypeCount":{"http":3,"tcp":2},"allowPortsStr":"10000-60000"}`
			return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
		case "/api/proxy/http":
			body := `{"proxies":[{"name":"inut_banahill.station1","status":"online","curConns":1,"conf":{"subdomain":"banahill-143"}}]}`
			return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
		default:
			return &http.Response{StatusCode: http.StatusNotFound, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{}`))}, nil
		}
	})
	router := NewRouter(d)

	// 1. Unauthenticated GET /api/v1/whoami -> 401 JSON.
	wUnauth := httptest.NewRecorder()
	router.ServeHTTP(wUnauth, apiRequest(http.MethodGet, "/api/v1/whoami", "", ""))
	if wUnauth.Code != http.StatusUnauthorized || !strings.Contains(wUnauth.Body.String(), `"unauthorized"`) {
		t.Fatalf("unauth whoami: code=%d body=%s", wUnauth.Code, wUnauth.Body.String())
	}

	// 2. GET /api/v1/whoami with Admin API key -> 200 JSON, CSP control-plane header.
	wWho := httptest.NewRecorder()
	router.ServeHTTP(wWho, apiRequest(http.MethodGet, "/api/v1/whoami", rawKey, ""))
	if wWho.Code != http.StatusOK {
		t.Fatalf("whoami: code=%d body=%s", wWho.Code, wWho.Body.String())
	}
	if csp := wWho.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") {
		t.Fatalf("/api/v1/ should get control-plane CSP, got %q", csp)
	}
	var who map[string]any
	_ = json.Unmarshal(wWho.Body.Bytes(), &who)
	if who["username"] != "root" || who["role"] != "admin" || who["authMethod"] != "api_key" {
		t.Fatalf("unexpected whoami payload: %+v", who)
	}

	// 3. GET /api/v1/servers with ?domain= filter & ensure no secrets leak.
	wSrvs := httptest.NewRecorder()
	router.ServeHTTP(wSrvs, apiRequest(http.MethodGet, "/api/v1/servers?domain=P2P.INUT.IO.VN", rawKey, ""))
	if wSrvs.Code != http.StatusOK {
		t.Fatalf("servers filter: code=%d body=%s", wSrvs.Code, wSrvs.Body.String())
	}
	if strings.Contains(wSrvs.Body.String(), "dash-secret-value") || strings.Contains(wSrvs.Body.String(), "cf-secret-value") {
		t.Fatalf("servers response leaked secrets: %s", wSrvs.Body.String())
	}
	var srvsResp struct {
		Servers []apiServer `json:"servers"`
	}
	_ = json.Unmarshal(wSrvs.Body.Bytes(), &srvsResp)
	if len(srvsResp.Servers) != 1 || srvsResp.Servers[0].ID != srvReady.ID || srvsResp.Servers[0].BindPort != 7008 || !srvsResp.Servers[0].HasCert {
		t.Fatalf("unexpected filtered servers: %+v", srvsResp)
	}

	// 4. GET /api/v1/servers/{id}?live=1 and /status.
	sidStr := strconv.FormatInt(srvReady.ID, 10)
	wOne := httptest.NewRecorder()
	router.ServeHTTP(wOne, apiRequest(http.MethodGet, "/api/v1/servers/"+sidStr+"?live=1", rawKey, ""))
	if wOne.Code != http.StatusOK {
		t.Fatalf("get server: code=%d body=%s", wOne.Code, wOne.Body.String())
	}
	var oneSrv apiServer
	_ = json.Unmarshal(wOne.Body.Bytes(), &oneSrv)
	if oneSrv.Live == nil || !oneSrv.Live.Online || oneSrv.Live.ClientCounts != 5 {
		t.Fatalf("expected live metrics on ?live=1, got %+v", oneSrv.Live)
	}

	wStat := httptest.NewRecorder()
	router.ServeHTTP(wStat, apiRequest(http.MethodGet, "/api/v1/servers/"+sidStr+"/status", rawKey, ""))
	if wStat.Code != http.StatusOK || !strings.Contains(wStat.Body.String(), `"online":true`) {
		t.Fatalf("server status: code=%d body=%s", wStat.Code, wStat.Body.String())
	}

	// 5. GET /api/v1/servers/{id}/proxies?type=http (admin ok, invalid type 400, draft 404, manager 403).
	wPxy := httptest.NewRecorder()
	router.ServeHTTP(wPxy, apiRequest(http.MethodGet, "/api/v1/servers/"+sidStr+"/proxies?type=http", rawKey, ""))
	if wPxy.Code != http.StatusOK || !strings.Contains(wPxy.Body.String(), "inut_banahill.station1") {
		t.Fatalf("proxies: code=%d body=%s", wPxy.Code, wPxy.Body.String())
	}
	wBadType := httptest.NewRecorder()
	router.ServeHTTP(wBadType, apiRequest(http.MethodGet, "/api/v1/servers/"+sidStr+"/proxies?type=bogus", rawKey, ""))
	if wBadType.Code != http.StatusBadRequest {
		t.Fatalf("bad proxy type: code=%d, want 400", wBadType.Code)
	}
	wDraftPxy := httptest.NewRecorder()
	router.ServeHTTP(wDraftPxy, apiRequest(http.MethodGet, "/api/v1/servers/"+strconv.FormatInt(srvDraft.ID, 10)+"/proxies", rawKey, ""))
	if wDraftPxy.Code != http.StatusNotFound {
		t.Fatalf("draft proxies: code=%d, want 404", wDraftPxy.Code)
	}
	rMgrPxy := authenticatedRequest(t, d, http.MethodGet, "/api/v1/servers/"+sidStr+"/proxies", "mgr", "mgr-password", nil)
	wMgrPxy := httptest.NewRecorder()
	router.ServeHTTP(wMgrPxy, rMgrPxy)
	if wMgrPxy.Code != http.StatusForbidden {
		t.Fatalf("manager proxies: code=%d, want 403", wMgrPxy.Code)
	}

	// 6. POST /api/v1/servers/{id}/frp-users on draft server (offline DB sync ok, non-fatal syncWarning).
	draftStr := strconv.FormatInt(srvDraft.ID, 10)
	wAdd := httptest.NewRecorder()
	router.ServeHTTP(wAdd, apiRequest(http.MethodPost, "/api/v1/servers/"+draftStr+"/frp-users", rawKey, `{"username":"inut_banahill"}`))
	if wAdd.Code != http.StatusCreated {
		t.Fatalf("create frp user: code=%d body=%s", wAdd.Code, wAdd.Body.String())
	}
	var addResp struct {
		Created     bool             `json:"created"`
		User        apiFrpUser       `json:"user"`
		Connection  apiFrpConnection `json:"connection"`
		Synced      bool             `json:"synced"`
		SyncWarning string           `json:"syncWarning"`
	}
	_ = json.Unmarshal(wAdd.Body.Bytes(), &addResp)
	if !addResp.Created || addResp.User.Token == "" || addResp.Connection.MetaToken != addResp.User.Token ||
		addResp.Connection.ServerPort != 9000 || addResp.Synced || addResp.SyncWarning == "" {
		t.Fatalf("unexpected create response: %+v", addResp)
	}

	// Duplicate without ensure -> 409 Conflict.
	wDup := httptest.NewRecorder()
	router.ServeHTTP(wDup, apiRequest(http.MethodPost, "/api/v1/servers/"+draftStr+"/frp-users", rawKey, `{"username":"inut_banahill"}`))
	if wDup.Code != http.StatusConflict {
		t.Fatalf("duplicate without ensure: code=%d, want 409", wDup.Code)
	}

	// Idempotent ensure: true -> 200 OK with same token.
	wEnsure := httptest.NewRecorder()
	router.ServeHTTP(wEnsure, apiRequest(http.MethodPost, "/api/v1/servers/"+draftStr+"/frp-users", rawKey, `{"username":"inut_banahill","ensure":true}`))
	if wEnsure.Code != http.StatusOK {
		t.Fatalf("ensure existing: code=%d body=%s", wEnsure.Code, wEnsure.Body.String())
	}
	var ensResp struct {
		Created bool       `json:"created"`
		User    apiFrpUser `json:"user"`
	}
	_ = json.Unmarshal(wEnsure.Body.Bytes(), &ensResp)
	if ensResp.Created || ensResp.User.Token != addResp.User.Token {
		t.Fatalf("ensure returned wrong token/created: %+v", ensResp)
	}

	// List users.
	wList := httptest.NewRecorder()
	router.ServeHTTP(wList, apiRequest(http.MethodGet, "/api/v1/servers/"+draftStr+"/frp-users", rawKey, ""))
	if wList.Code != http.StatusOK || !strings.Contains(wList.Body.String(), addResp.User.Token) {
		t.Fatalf("list frp users: code=%d body=%s", wList.Code, wList.Body.String())
	}

	// Rotate by username.
	wRot := httptest.NewRecorder()
	router.ServeHTTP(wRot, apiRequest(http.MethodPost, "/api/v1/servers/"+draftStr+"/frp-users/inut_banahill/rotate", rawKey, ""))
	if wRot.Code != http.StatusOK {
		t.Fatalf("rotate frp user: code=%d body=%s", wRot.Code, wRot.Body.String())
	}
	var rotResp struct {
		User apiFrpUser `json:"user"`
	}
	_ = json.Unmarshal(wRot.Body.Bytes(), &rotResp)
	if rotResp.User.Token == "" || rotResp.User.Token == addResp.User.Token {
		t.Fatalf("rotate did not change token: old=%q new=%q", addResp.User.Token, rotResp.User.Token)
	}

	// Delete by ID.
	wDel := httptest.NewRecorder()
	router.ServeHTTP(wDel, apiRequest(http.MethodDelete, "/api/v1/servers/"+draftStr+"/frp-users/"+strconv.FormatInt(addResp.User.ID, 10), rawKey, ""))
	if wDel.Code != http.StatusOK || !strings.Contains(wDel.Body.String(), `"deleted":true`) {
		t.Fatalf("delete frp user: code=%d body=%s", wDel.Code, wDel.Body.String())
	}

	// 7. API key is forbidden from mutating /accounts* Web UI endpoints.
	rAcctMut := apiRequest(http.MethodPost, "/accounts/api-keys", rawKey, url.Values{"name": {"self-mint"}}.Encode())
	rAcctMut.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	wAcctMut := httptest.NewRecorder()
	router.ServeHTTP(wAcctMut, rAcctMut)
	if wAcctMut.Code != http.StatusForbidden {
		t.Fatalf("API key on /accounts/api-keys = %d, want 403", wAcctMut.Code)
	}

	// 8. Interactive admin session can mint and revoke API keys on /accounts.
	rUIMint := authenticatedRequest(t, d, http.MethodPost, "/accounts/api-keys", "root", "root-password", url.Values{"name": {"ui-minted"}})
	wUIMint := httptest.NewRecorder()
	router.ServeHTTP(wUIMint, rUIMint)
	if wUIMint.Code != http.StatusOK || !strings.Contains(wUIMint.Body.String(), "ui-minted") || !strings.Contains(wUIMint.Body.String(), store.APIKeyPrefix) {
		t.Fatalf("UI mint API key failed: code=%d", wUIMint.Code)
	}
	keys, _ := d.Store.ListAPIKeys()
	var mintedID int64
	for _, k := range keys {
		if k.Name == "ui-minted" {
			mintedID = k.ID
		}
	}
	if mintedID == 0 {
		t.Fatal("ui-minted key not found in DB")
	}
	rUIDel := authenticatedRequest(t, d, http.MethodPost, "/accounts/api-keys/"+strconv.FormatInt(mintedID, 10)+"/delete", "root", "root-password", nil)
	wUIDel := httptest.NewRecorder()
	router.ServeHTTP(wUIDel, rUIDel)
	if wUIDel.Code != http.StatusOK {
		t.Fatalf("UI delete API key failed: code=%d", wUIDel.Code)
	}
	keysAfter, _ := d.Store.ListAPIKeys()
	for _, k := range keysAfter {
		if k.ID == mintedID {
			t.Fatal("ui-minted key was not deleted")
		}
	}
}
