package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/auth"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/store"
)

type apiServer struct {
	ID                int64          `json:"id"`
	Name              string         `json:"name"`
	Host              string         `json:"host"`
	Domain            string         `json:"domain"`
	Domain2           string         `json:"domain2,omitempty"`
	ServerAddr        string         `json:"serverAddr"`
	BindPort          int            `json:"bindPort"`
	BindUDPPort       int            `json:"bindUdpPort,omitempty"`
	DashboardPort     int            `json:"dashboardPort"`
	VhostHTTPPort     int            `json:"vhostHttpPort"`
	VhostHTTPSPort    int            `json:"vhostHttpsPort,omitempty"`
	FpmuPort          int            `json:"fpmuPort"`
	TCPMux            bool           `json:"tcpMux"`
	NatPortStart      int            `json:"natPortStart"`
	NatPortEnd        int            `json:"natPortEnd"`
	MaxPortsPerClient int            `json:"maxPortsPerClient"`
	Status            string         `json:"status"`
	FrpsVersion       string         `json:"frpsVersion,omitempty"`
	FrpUserCount      int            `json:"frpUserCount"`
	HasCert           bool           `json:"hasCert"`
	CertDays          int            `json:"certDays,omitempty"`
	HasCert2          bool           `json:"hasCert2"`
	Cert2Days         int            `json:"cert2Days,omitempty"`
	Live              *apiLiveStatus `json:"live,omitempty"`
}

type apiLiveStatus struct {
	Online          bool             `json:"online"`
	Error           string           `json:"error,omitempty"`
	Version         string           `json:"version,omitempty"`
	ClientCounts    int64            `json:"clientCounts"`
	CurConns        int64            `json:"curConns"`
	TotalTrafficIn  int64            `json:"totalTrafficIn"`
	TotalTrafficOut int64            `json:"totalTrafficOut"`
	TrafficOutHuman string           `json:"trafficOutHuman"`
	ProxyTypeCounts map[string]int64 `json:"proxyTypeCounts,omitempty"`
	AllowPorts      string           `json:"allowPorts,omitempty"`
}

type apiFrpUser struct {
	ID          int64  `json:"id"`
	ServerID    int64  `json:"serverId"`
	Username    string `json:"username"`
	Enabled     bool   `json:"enabled"`
	CreatorName string `json:"creatorName,omitempty"`
	CanManage   bool   `json:"canManage"`
	CreatedAt   int64  `json:"createdAt"`
	Token       string `json:"token,omitempty"`
}

type apiFrpServerMeta struct {
	ID                int64  `json:"id"`
	Name              string `json:"name"`
	ServerAddr        string `json:"serverAddr"`
	ServerPort        int    `json:"serverPort"`
	SubdomainHost     string `json:"subdomainHost,omitempty"`
	NatPortStart      int    `json:"natPortStart"`
	NatPortEnd        int    `json:"natPortEnd"`
	MaxPortsPerClient int    `json:"maxPortsPerClient"`
}

type apiFrpConnection struct {
	ServerAddr        string `json:"serverAddr"`
	ServerPort        int    `json:"serverPort"`
	User              string `json:"user"`
	MetaToken         string `json:"metaToken"`
	SubdomainHost     string `json:"subdomainHost,omitempty"`
	NatPortRange      string `json:"natPortRange"`
	MaxPortsPerClient int    `json:"maxPortsPerClient"`
}

func writeAPIJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, code, v)
}

func writeAPIError(w http.ResponseWriter, code int, msg string) {
	writeAPIJSON(w, code, map[string]string{"error": msg})
}

func requireAdminAPI(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !auth.IsAdmin(r) {
			writeAPIError(w, http.StatusForbidden, "forbidden — admin only")
			return
		}
		h(w, r)
	}
}

func serverAddrFor(s store.Server) string {
	if s.Domain != "" {
		return s.Domain
	}
	return s.Host
}

func toAPILiveStatus(st serverLiveStatus) apiLiveStatus {
	return apiLiveStatus{
		Online:          st.Online,
		Error:           st.Error,
		Version:         st.Version,
		ClientCounts:    st.ClientCounts,
		CurConns:        st.CurConns,
		TotalTrafficIn:  st.TotalTrafficIn,
		TotalTrafficOut: st.TotalTrafficOut,
		TrafficOutHuman: st.TrafficOutHuman(),
		ProxyTypeCounts: st.ProxyTypeCounts,
		AllowPorts:      st.AllowPorts,
	}
}

func (d Deps) toAPIServer(s store.Server, userCount int) apiServer {
	out := apiServer{
		ID:                s.ID,
		Name:              s.Name,
		Host:              s.Host,
		Domain:            s.Domain,
		Domain2:           s.Domain2,
		ServerAddr:        serverAddrFor(s),
		BindPort:          s.BindPort,
		BindUDPPort:       s.BindUDPPort,
		DashboardPort:     s.DashboardPort,
		VhostHTTPPort:     s.VhostHTTPPort,
		VhostHTTPSPort:    s.VhostHTTPSPort,
		FpmuPort:          s.FpmuPort,
		TCPMux:            s.TCPMux,
		NatPortStart:      s.NatPortStart,
		NatPortEnd:        s.NatPortEnd,
		MaxPortsPerClient: s.MaxPortsPerClient,
		Status:            s.Status,
		FrpsVersion:       s.FrpsVersion,
		FrpUserCount:      userCount,
	}
	if s.Domain != "" {
		if c, err := d.Store.GetCert(s.ID, s.Domain); err == nil {
			out.HasCert = true
			out.CertDays = c.DaysRemaining()
		}
	}
	if s.Domain2 != "" {
		if c2, err := d.Store.GetCert(s.ID, s.Domain2); err == nil {
			out.HasCert2 = true
			out.Cert2Days = c2.DaysRemaining()
		}
	}
	return out
}

func (d Deps) lookupServerAPI(w http.ResponseWriter, r *http.Request) (store.Server, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeAPIError(w, http.StatusNotFound, "server not found")
		return store.Server{}, false
	}
	s, err := d.Store.GetServer(id)
	if errors.Is(err, store.ErrNotFound) {
		writeAPIError(w, http.StatusNotFound, "server not found")
		return store.Server{}, false
	}
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return store.Server{}, false
	}
	if !d.canAccessServer(r, s.ID) {
		writeAPIError(w, http.StatusNotFound, "server not found")
		return store.Server{}, false
	}
	return s, true
}

func (d Deps) resolveFrpUserAPI(w http.ResponseWriter, s store.Server, rawRef string) (store.FrpUser, bool) {
	rawRef = strings.TrimSpace(rawRef)
	if rawRef == "" {
		writeAPIError(w, http.StatusNotFound, "frp user not found")
		return store.FrpUser{}, false
	}
	if uid, err := strconv.ParseInt(rawRef, 10, 64); err == nil && uid > 0 {
		u, err := d.Store.GetFrpUser(uid)
		if err != nil || u.ServerID != s.ID {
			writeAPIError(w, http.StatusNotFound, "frp user not found")
			return store.FrpUser{}, false
		}
		return u, true
	}
	users, err := d.Store.ListFrpUsers(s.ID)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return store.FrpUser{}, false
	}
	for _, u := range users {
		if u.Username == rawRef {
			return u, true
		}
	}
	writeAPIError(w, http.StatusNotFound, "frp user not found")
	return store.FrpUser{}, false
}

func buildAPIFrpConnection(s store.Server, username, token string) apiFrpConnection {
	return apiFrpConnection{
		ServerAddr:        serverAddrFor(s),
		ServerPort:        s.BindPort,
		User:              username,
		MetaToken:         token,
		SubdomainHost:     s.Domain,
		NatPortRange:      fmt.Sprintf("%d-%d", s.NatPortStart, s.NatPortEnd),
		MaxPortsPerClient: s.MaxPortsPerClient,
	}
}

func buildAPIFrpServerMeta(s store.Server) apiFrpServerMeta {
	return apiFrpServerMeta{
		ID:                s.ID,
		Name:              s.Name,
		ServerAddr:        serverAddrFor(s),
		ServerPort:        s.BindPort,
		SubdomainHost:     s.Domain,
		NatPortStart:      s.NatPortStart,
		NatPortEnd:        s.NatPortEnd,
		MaxPortsPerClient: s.MaxPortsPerClient,
	}
}

// apiWhoami handles GET /api/v1/whoami.
func (d Deps) apiWhoami(w http.ResponseWriter, r *http.Request) {
	method := "session"
	if auth.IsAPIKeyAuth(r) {
		method = "api_key"
	}
	writeAPIJSON(w, http.StatusOK, map[string]any{
		"username":   auth.CurrentUser(r),
		"role":       auth.CurrentRole(r),
		"authMethod": method,
		"apiKeyId":   auth.CurrentAPIKeyID(r),
	})
}

// apiServersList handles GET /api/v1/servers.
func (d Deps) apiServersList(w http.ResponseWriter, r *http.Request) {
	var servers []store.Server
	var err error
	if auth.IsAdmin(r) {
		servers, err = d.Store.ListServers()
	} else {
		servers, err = d.Store.ListServersForUser(auth.CurrentUserID(r))
	}
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}
	counts, _ := d.Store.CountFrpUsersByServer()
	filterDomain := strings.TrimSpace(r.URL.Query().Get("domain"))
	filterName := strings.TrimSpace(r.URL.Query().Get("name"))

	out := make([]apiServer, 0, len(servers))
	for _, s := range servers {
		if filterDomain != "" && !strings.EqualFold(s.Domain, filterDomain) && !strings.EqualFold(s.Domain2, filterDomain) {
			continue
		}
		if filterName != "" && !strings.EqualFold(s.Name, filterName) {
			continue
		}
		out = append(out, d.toAPIServer(s, counts[s.ID]))
	}
	writeAPIJSON(w, http.StatusOK, map[string]any{"servers": out})
}

// apiServerGet handles GET /api/v1/servers/{id}.
func (d Deps) apiServerGet(w http.ResponseWriter, r *http.Request) {
	s, ok := d.lookupServerAPI(w, r)
	if !ok {
		return
	}
	counts, _ := d.Store.CountFrpUsersByServer()
	out := d.toAPIServer(s, counts[s.ID])
	if r.URL.Query().Get("live") == "1" {
		live := toAPILiveStatus(d.fetchServerStatus(r.Context(), s))
		out.Live = &live
	}
	writeAPIJSON(w, http.StatusOK, out)
}

// apiServerStatus handles GET /api/v1/servers/{id}/status.
func (d Deps) apiServerStatus(w http.ResponseWriter, r *http.Request) {
	s, ok := d.lookupServerAPI(w, r)
	if !ok {
		return
	}
	writeAPIJSON(w, http.StatusOK, toAPILiveStatus(d.fetchServerStatus(r.Context(), s)))
}

// apiServerProxies handles GET /api/v1/servers/{id}/proxies (admin only).
func (d Deps) apiServerProxies(w http.ResponseWriter, r *http.Request) {
	s, ok := d.lookupServerAPI(w, r)
	if !ok {
		return
	}
	typ := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("type")))
	if typ == "" {
		typ = "http"
	}
	switch typ {
	case "tcp", "udp", "http", "https", "stcp", "sudp", "xtcp":
	default:
		writeAPIError(w, http.StatusBadRequest, "invalid proxy type (allowed: tcp, udp, http, https, stcp, sudp, xtcp)")
		return
	}
	if s.Status != "ready" || s.Domain == "" {
		writeAPIError(w, http.StatusNotFound, "server is not ready or has no dashboard domain")
		return
	}

	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, "https://"+s.Domain+"/api/proxy/"+typ, nil)
	if err != nil {
		writeAPIError(w, http.StatusBadGateway, err.Error())
		return
	}
	req.SetBasicAuth(s.DashUser, s.DashPassword)

	resp, err := d.upstreamHTTPClient(6 * time.Second).Do(req)
	if err != nil {
		writeAPIError(w, http.StatusBadGateway, "failed to reach upstream FRPS dashboard")
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		writeAPIError(w, http.StatusBadGateway, fmt.Sprintf("upstream FRPS dashboard returned HTTP %d", resp.StatusCode))
		return
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		writeAPIError(w, http.StatusBadGateway, "failed reading upstream FRPS proxy list")
		return
	}
	var parsed struct {
		Proxies json.RawMessage `json:"proxies"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		writeAPIError(w, http.StatusBadGateway, "invalid JSON from upstream FRPS dashboard")
		return
	}
	proxies := parsed.Proxies
	if len(proxies) == 0 || string(proxies) == "null" {
		proxies = json.RawMessage("[]")
	}

	writeAPIJSON(w, http.StatusOK, map[string]any{
		"serverId":  s.ID,
		"domain":    s.Domain,
		"proxyType": typ,
		"proxies":   proxies,
	})
}

// apiFrpUsersList handles GET /api/v1/servers/{id}/frp-users.
func (d Deps) apiFrpUsersList(w http.ResponseWriter, r *http.Request) {
	s, ok := d.lookupServerAPI(w, r)
	if !ok {
		return
	}
	users, err := d.Store.ListFrpUsers(s.ID)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}
	blobs, _ := d.Store.FrpTokenBlobs(s.ID)
	rows := make([]apiFrpUser, 0, len(users))
	for _, u := range users {
		manageable := canManageFrpUser(r, u)
		tok := ""
		if manageable && d.Sealer != nil {
			if b, exists := blobs[u.Username]; exists {
				if pt, err := d.Sealer.Open(b); err == nil {
					tok = string(pt)
				}
			}
		}
		rows = append(rows, apiFrpUser{
			ID:          u.ID,
			ServerID:    u.ServerID,
			Username:    u.Username,
			Enabled:     u.Enabled,
			CreatorName: u.CreatorName,
			CanManage:   manageable,
			CreatedAt:   u.CreatedAt,
			Token:       tok,
		})
	}
	writeAPIJSON(w, http.StatusOK, map[string]any{
		"server": buildAPIFrpServerMeta(s),
		"users":  rows,
	})
}

type apiFrpUserCreateReq struct {
	Username string `json:"username"`
	Token    string `json:"token"`
	Ensure   bool   `json:"ensure"`
}

func parseFrpUserCreateInput(r *http.Request) (apiFrpUserCreateReq, error) {
	var in apiFrpUserCreateReq
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.HasPrefix(ct, "application/json") {
		dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
		if err := dec.Decode(&in); err != nil {
			return in, fmt.Errorf("invalid JSON request body")
		}
	} else {
		if err := r.ParseForm(); err != nil {
			return in, fmt.Errorf("invalid form body")
		}
		in.Username = r.PostFormValue("username")
		in.Token = r.PostFormValue("token")
		ev := strings.ToLower(strings.TrimSpace(r.PostFormValue("ensure")))
		in.Ensure = ev == "1" || ev == "true" || ev == "yes"
	}
	in.Username = strings.TrimSpace(in.Username)
	in.Token = strings.TrimSpace(in.Token)
	return in, nil
}

// apiFrpUserAdd handles POST /api/v1/servers/{id}/frp-users.
func (d Deps) apiFrpUserAdd(w http.ResponseWriter, r *http.Request) {
	s, ok := d.lookupServerAPI(w, r)
	if !ok {
		return
	}
	if d.Sealer == nil {
		writeAPIError(w, http.StatusInternalServerError, "sealer not configured")
		return
	}
	in, err := parseFrpUserCreateInput(r)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !validFrpName(in.Username) {
		writeAPIError(w, http.StatusBadRequest, "username must match [A-Za-z0-9._-]{1,64}")
		return
	}
	if in.Token != "" && !validFrpToken(in.Token) {
		writeAPIError(w, http.StatusBadRequest, "invalid token (cannot contain spaces, '=' or control characters)")
		return
	}

	users, err := d.Store.ListFrpUsers(s.ID)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, existing := range users {
		if existing.Username != in.Username {
			continue
		}
		if !in.Ensure {
			writeAPIError(w, http.StatusConflict, "frp user already exists on this server")
			return
		}
		if !canManageFrpUser(r, existing) {
			writeAPIError(w, http.StatusForbidden, "forbidden — cannot view or manage another owner's frp user")
			return
		}
		blobs, err := d.Store.FrpTokenBlobs(s.ID)
		if err != nil {
			writeAPIError(w, http.StatusInternalServerError, err.Error())
			return
		}
		b, exists := blobs[existing.Username]
		if !exists {
			writeAPIError(w, http.StatusConflict, "existing frp user is disabled")
			return
		}
		pt, err := d.Sealer.Open(b)
		if err != nil {
			writeAPIError(w, http.StatusInternalServerError, "failed to decrypt existing token")
			return
		}
		tok := string(pt)
		writeAPIJSON(w, http.StatusOK, map[string]any{
			"created": false,
			"user": apiFrpUser{
				ID:          existing.ID,
				ServerID:    existing.ServerID,
				Username:    existing.Username,
				Enabled:     existing.Enabled,
				CreatorName: existing.CreatorName,
				CanManage:   true,
				CreatedAt:   existing.CreatedAt,
				Token:       tok,
			},
			"connection": buildAPIFrpConnection(s, existing.Username, tok),
			"synced":     true,
		})
		return
	}

	tok := in.Token
	if tok == "" {
		tok = randToken()
	}
	blob, err := d.Sealer.Seal([]byte(tok))
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}
	u, err := d.Store.AddFrpUser(s.ID, in.Username, blob, auth.CurrentUserID(r))
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			writeAPIError(w, http.StatusConflict, "frp user already exists on this server")
			return
		}
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}
	syncErr := d.syncUsers(s)
	writeAPIJSON(w, http.StatusCreated, map[string]any{
		"created": true,
		"user": apiFrpUser{
			ID:          u.ID,
			ServerID:    u.ServerID,
			Username:    u.Username,
			Enabled:     u.Enabled,
			CreatorName: auth.CurrentUser(r),
			CanManage:   true,
			CreatedAt:   u.CreatedAt,
			Token:       tok,
		},
		"connection":  buildAPIFrpConnection(s, u.Username, tok),
		"synced":      syncErr == "",
		"syncWarning": syncErr,
	})
}

// apiFrpUserRotate handles POST /api/v1/servers/{id}/frp-users/{uid}/rotate.
func (d Deps) apiFrpUserRotate(w http.ResponseWriter, r *http.Request) {
	s, ok := d.lookupServerAPI(w, r)
	if !ok {
		return
	}
	if d.Sealer == nil {
		writeAPIError(w, http.StatusInternalServerError, "sealer not configured")
		return
	}
	u, ok := d.resolveFrpUserAPI(w, s, r.PathValue("uid"))
	if !ok {
		return
	}
	if !canManageFrpUser(r, u) {
		writeAPIError(w, http.StatusForbidden, "forbidden — cannot rotate another owner's frp user")
		return
	}
	tok := randToken()
	blob, err := d.Sealer.Seal([]byte(tok))
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := d.Store.UpdateFrpToken(u.ID, blob); err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}
	syncErr := d.syncUsers(s)
	writeAPIJSON(w, http.StatusOK, map[string]any{
		"user": apiFrpUser{
			ID:          u.ID,
			ServerID:    u.ServerID,
			Username:    u.Username,
			Enabled:     u.Enabled,
			CreatorName: u.CreatorName,
			CanManage:   true,
			CreatedAt:   u.CreatedAt,
			Token:       tok,
		},
		"connection":  buildAPIFrpConnection(s, u.Username, tok),
		"synced":      syncErr == "",
		"syncWarning": syncErr,
	})
}

// apiFrpUserDelete handles DELETE /api/v1/servers/{id}/frp-users/{uid} and
// POST /api/v1/servers/{id}/frp-users/{uid}/delete.
func (d Deps) apiFrpUserDelete(w http.ResponseWriter, r *http.Request) {
	s, ok := d.lookupServerAPI(w, r)
	if !ok {
		return
	}
	u, ok := d.resolveFrpUserAPI(w, s, r.PathValue("uid"))
	if !ok {
		return
	}
	if !canManageFrpUser(r, u) {
		writeAPIError(w, http.StatusForbidden, "forbidden — cannot delete another owner's frp user")
		return
	}
	if err := d.Store.DeleteFrpUser(u.ID); err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}
	syncErr := d.syncUsers(s)
	writeAPIJSON(w, http.StatusOK, map[string]any{
		"deleted":     true,
		"id":          u.ID,
		"username":    u.Username,
		"synced":      syncErr == "",
		"syncWarning": syncErr,
	})
}
