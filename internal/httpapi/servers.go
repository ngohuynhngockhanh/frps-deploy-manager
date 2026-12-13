package httpapi

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/auth"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/remote"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/store"
)

// newServerDefaults returns a Server pre-filled with sensible defaults for the
// "add server" form.
func newServerDefaults() store.Server {
	return store.Server{
		SSHPort: 6464, SSHUser: "root", AuthKind: "agent",
		Project: "frps", RemoteBase: "/root/inut-jsc",
		BindPort: 9000, DashboardPort: 9001, VhostHTTPPort: 9002, FpmuPort: 9003,
		NatPortStart: 10000, NatPortEnd: 60000, MaxPortsPerClient: 50,
		DashUser: "admin",
	}
}

func (d Deps) serverNew(w http.ResponseWriter, r *http.Request) {
	d.render(w, r, "server_form.html", formData{Server: newServerDefaults(), IsNew: true})
}

func (d Deps) serverEdit(w http.ResponseWriter, r *http.Request) {
	s, ok := d.lookupServer(w, r)
	if !ok {
		return
	}
	d.render(w, r, "server_form.html", formData{Server: s, IsNew: false})
}

type serverDetailView struct {
	Server       store.Server
	ActiveTab    string
	DeployEvents []store.DeployEvent
	ActiveJobID  string
}

func (d Deps) serverDetail(w http.ResponseWriter, r *http.Request) {
	s, ok := d.lookupServer(w, r)
	if !ok {
		return
	}
	tab := strings.TrimSpace(r.URL.Query().Get("tab"))
	if tab == "" {
		tab = "users"
	}
	switch tab {
	case "users", "overview", "certs", "deploy":
	default:
		tab = "users"
	}
	if tab == "deploy" && !auth.IsAdmin(r) {
		http.Error(w, "forbidden — admin only", http.StatusForbidden)
		return
	}
	view := serverDetailView{
		Server:    s,
		ActiveTab: tab,
	}
	if auth.IsAdmin(r) {
		events, err := d.Store.RecentDeployEvents(s.ID, 30)
		if err == nil {
			view.DeployEvents = events
		}
		if j := d.activeDeployJob(s.ID); j != nil {
			view.ActiveJobID = j.ID
		}
	}
	d.render(w, r, "server_detail.html", view)
}

// serverCreate handles POST /servers.
func (d Deps) serverCreate(w http.ResponseWriter, r *http.Request) {
	s, fieldErrs, err := parseServerForm(r, newServerDefaults())
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		d.render(w, r, "server_form.html", formData{Server: s, IsNew: true, Err: err.Error(), FieldErrs: fieldErrs})
		return
	}
	created, err := d.Store.CreateServer(s)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		d.render(w, r, "server_form.html", formData{Server: s, IsNew: true, Err: friendlyDBErr(err)})
		return
	}
	http.Redirect(w, r, "/servers/"+strconv.FormatInt(created.ID, 10), http.StatusSeeOther)
}

// serverUpdate handles POST /servers/{id}.
func (d Deps) serverUpdate(w http.ResponseWriter, r *http.Request) {
	cur, ok := d.lookupServer(w, r)
	if !ok {
		return
	}
	s, fieldErrs, err := parseServerForm(r, cur)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		d.render(w, r, "server_form.html", formData{Server: s, IsNew: false, Err: err.Error(), FieldErrs: fieldErrs})
		return
	}
	s.ID = cur.ID
	if err := d.Store.UpdateServer(s); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		d.render(w, r, "server_form.html", formData{Server: s, IsNew: false, Err: friendlyDBErr(err)})
		return
	}
	http.Redirect(w, r, "/servers/"+strconv.FormatInt(cur.ID, 10), http.StatusSeeOther)
}

// serverDelete handles POST /servers/{id}/delete.
func (d Deps) serverDelete(w http.ResponseWriter, r *http.Request) {
	s, ok := d.lookupServer(w, r)
	if !ok {
		return
	}
	if cn := r.PostFormValue("confirm_name"); cn != "" && cn != s.Name {
		http.Error(w, "Tên xác nhận không khớp với tên máy chủ.", http.StatusBadRequest)
		return
	}
	if err := d.Store.DeleteServer(s.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// --- helpers ---

type formData struct {
	Server    store.Server
	IsNew     bool
	Err       string
	FieldErrs map[string]string
}

func (d Deps) render(w http.ResponseWriter, r *http.Request, page string, data any) {
	if err := d.Render.Render(w, page, d.page(r, data)); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (d Deps) lookupServer(w http.ResponseWriter, r *http.Request) (store.Server, bool) {
	id, ok := parseID(w, r)
	if !ok {
		return store.Server{}, false
	}
	s, err := d.Store.GetServer(id)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return store.Server{}, false
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return store.Server{}, false
	}
	if !d.canAccessServer(r, s.ID) {
		http.NotFound(w, r) // managers can't even see it exists
		return store.Server{}, false
	}
	return s, true
}

// canAccessServer reports whether the current operator may view a server:
// admins see all; managers only their assigned sites.
func (d Deps) canAccessServer(r *http.Request, serverID int64) bool {
	if auth.IsAdmin(r) {
		return true
	}
	ok, _ := d.Store.UserCanAccess(auth.CurrentUserID(r), serverID)
	return ok
}

func parseID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return 0, false
	}
	return id, true
}

func parseServerForm(r *http.Request, base store.Server) (store.Server, map[string]string, error) {
	fieldErrs := make(map[string]string)
	if err := r.ParseForm(); err != nil {
		return base, fieldErrs, err
	}
	s := base
	s.Name = strings.TrimSpace(r.PostFormValue("name"))
	s.Host = strings.TrimSpace(r.PostFormValue("host"))
	s.SSHUser = strings.TrimSpace(orDefault(r.PostFormValue("ssh_user"), "root"))
	s.Project = strings.TrimSpace(orDefault(r.PostFormValue("project"), "frps"))
	s.RemoteBase = strings.TrimSpace(orDefault(r.PostFormValue("remote_base"), "/root/inut-jsc"))
	s.Domain = strings.TrimSpace(r.PostFormValue("domain"))
	s.CertEmail = strings.TrimSpace(r.PostFormValue("cert_email"))
	s.DashUser = strings.TrimSpace(orDefault(r.PostFormValue("dash_user"), "admin"))

	if v := r.PostFormValue("dash_password"); v != "" {
		s.DashPassword = v
	}
	if r.PostFormValue("clear_cf_token") != "" {
		s.CFToken = ""
	}
	if v := strings.TrimSpace(r.PostFormValue("cf_token")); v != "" {
		s.CFToken = v
	}
	s.Domain2 = strings.TrimSpace(r.PostFormValue("domain2"))
	if r.PostFormValue("clear_cf_token2") != "" {
		s.CFToken2 = ""
	}
	if v := strings.TrimSpace(r.PostFormValue("cf_token2")); v != "" {
		s.CFToken2 = v
	}
	if ak := strings.TrimSpace(r.PostFormValue("auth_kind")); ak != "" {
		s.AuthKind = ak
	}
	s.KeyRef = strings.TrimSpace(r.PostFormValue("key_ref"))
	s.TCPMux = r.PostFormValue("tcp_mux") != ""

	addErr := func(field, msg string) {
		if _, exists := fieldErrs[field]; !exists {
			fieldErrs[field] = msg
		}
	}

	// Control character checks (prevent INI / header / shell injection).
	if hasControlChars(s.Name) {
		addErr("name", "Tên máy chủ không được chứa ký tự điều khiển hoặc xuống dòng.")
	}
	if hasControlChars(s.KeyRef) {
		addErr("key_ref", "Đường dẫn SSH key không được chứa ký tự điều khiển.")
	}
	if hasControlChars(s.DashUser) {
		addErr("dash_user", "Dashboard user không được chứa ký tự điều khiển hoặc xuống dòng.")
	}
	if hasControlChars(s.DashPassword) {
		addErr("dash_password", "Dashboard password không được chứa ký tự điều khiển hoặc xuống dòng.")
	}
	if hasControlChars(s.CFToken) {
		addErr("cf_token", "Cloudflare token không được chứa ký tự điều khiển hoặc xuống dòng.")
	}
	if hasControlChars(s.CFToken2) {
		addErr("cf_token2", "Cloudflare token phụ không được chứa ký tự điều khiển hoặc xuống dòng.")
	}

	if s.Name == "" {
		addErr("name", "Tên máy chủ là bắt buộc.")
	}
	if s.Host == "" {
		addErr("host", "Địa chỉ host/IP là bắt buộc.")
	} else if !validHostname(s.Host) && net.ParseIP(s.Host) == nil {
		addErr("host", "Host phải là IP hoặc tên miền hợp lệ.")
	}
	if !validSSHUser(s.SSHUser) {
		addErr("ssh_user", "SSH user chỉ được gồm chữ, số, '.', '_' hoặc '-'.")
	}
	if s.AuthKind != "agent" && s.AuthKind != "key_path" {
		addErr("auth_kind", "Phương thức xác thực SSH không hợp lệ.")
	}
	if s.AuthKind == "key_path" && s.KeyRef == "" {
		addErr("key_ref", "Cần nhập đường dẫn file key khi chọn key file path.")
	}
	if !validProject(s.Project) {
		addErr("project", "Project chỉ được chữ thường, số và dấu gạch ngang (a-z 0-9 -).")
	}
	if !validPath(s.RemoteBase) {
		addErr("remote_base", "Remote base phải là đường dẫn tuyệt đối hợp lệ và không chứa '..'.")
	}
	if !validHostname(s.Domain) {
		addErr("domain", "Domain chính không phải tên miền hợp lệ.")
	}
	if s.Domain2 != "" && !validHostname(s.Domain2) {
		addErr("domain2", "Domain phụ không phải tên miền hợp lệ.")
	}
	if s.Domain != "" && s.Domain2 != "" && strings.EqualFold(s.Domain, s.Domain2) {
		addErr("domain2", "Domain phụ không được trùng với domain chính.")
	}
	if !validEmail(s.CertEmail) {
		addErr("cert_email", "Email cấp chứng chỉ không hợp lệ.")
	}

	// Explicit port parsing (no silent fallback on non-numeric input).
	parseReqPort := func(field, label string, cur int) int {
		raw := strings.TrimSpace(r.PostFormValue(field))
		if raw == "" {
			if cur >= 1 && cur <= 65535 {
				return cur
			}
			addErr(field, label+" là bắt buộc (1–65535).")
			return cur
		}
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > 65535 {
			addErr(field, label+" phải là số nguyên từ 1 đến 65535.")
			return cur
		}
		return v
	}
	parseOptPort := func(field, label string) int {
		raw := strings.TrimSpace(r.PostFormValue(field))
		if raw == "" || raw == "0" {
			return 0
		}
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > 65535 {
			addErr(field, label+" phải là 0 (tắt) hoặc từ 1 đến 65535.")
			return 0
		}
		return v
	}
	parseIntRange := func(field, label string, min, max, cur int) int {
		raw := strings.TrimSpace(r.PostFormValue(field))
		if raw == "" {
			if cur >= min && cur <= max {
				return cur
			}
			addErr(field, fmt.Sprintf("%s phải nằm trong %d–%d.", label, min, max))
			return cur
		}
		v, err := strconv.Atoi(raw)
		if err != nil || v < min || v > max {
			addErr(field, fmt.Sprintf("%s phải là số nguyên từ %d đến %d.", label, min, max))
			return cur
		}
		return v
	}

	s.SSHPort = parseReqPort("ssh_port", "SSH port", s.SSHPort)
	s.BindPort = parseReqPort("bind_port", "bindPort", s.BindPort)
	s.DashboardPort = parseReqPort("dashboard_port", "Cổng dashboard", s.DashboardPort)
	s.VhostHTTPPort = parseReqPort("vhost_http_port", "Cổng vhostHTTP", s.VhostHTTPPort)
	s.FpmuPort = parseReqPort("fpmu_port", "Cổng fp-multiuser", s.FpmuPort)
	s.BindUDPPort = parseOptPort("bind_udp_port", "bind_udp_port")
	s.VhostHTTPSPort = parseOptPort("vhost_https_port", "vhost_https_port")
	s.TCPMuxHTTPConnectPort = parseOptPort("tcpmux_httpconnect_port", "tcpmux_httpconnect_port")
	s.NatPortStart = parseIntRange("nat_port_start", "NAT port bắt đầu", 1024, 65535, s.NatPortStart)
	s.NatPortEnd = parseIntRange("nat_port_end", "NAT port kết thúc", 1024, 65535, s.NatPortEnd)
	s.MaxPortsPerClient = parseIntRange("max_ports_per_client", "Giới hạn port mỗi client", 1, 1000, s.MaxPortsPerClient)

	if s.NatPortStart > s.NatPortEnd {
		addErr("nat_port_start", "Cổng NAT bắt đầu không được lớn hơn cổng kết thúc.")
	}

	// Port uniqueness across active ports.
	portEntries := []struct {
		field string
		port  int
	}{
		{"ssh_port", s.SSHPort},
		{"bind_port", s.BindPort},
		{"dashboard_port", s.DashboardPort},
		{"vhost_http_port", s.VhostHTTPPort},
		{"fpmu_port", s.FpmuPort},
		{"bind_udp_port", s.BindUDPPort},
		{"vhost_https_port", s.VhostHTTPSPort},
		{"tcpmux_httpconnect_port", s.TCPMuxHTTPConnectPort},
	}
	seenPorts := make(map[int]string)
	for _, pe := range portEntries {
		if pe.port <= 0 {
			continue
		}
		if prev, dup := seenPorts[pe.port]; dup {
			addErr(pe.field, fmt.Sprintf("Cổng %d bị trùng với %s.", pe.port, prev))
		} else {
			seenPorts[pe.port] = pe.field
		}
	}

	// Non-overlap with NAT range.
	if s.NatPortStart <= s.NatPortEnd {
		for _, p := range remote.InterestingPorts(s) {
			if p >= s.NatPortStart && p <= s.NatPortEnd {
				addErr("nat_port_start", fmt.Sprintf("Dải NAT không được chứa cổng điều khiển FRPS (%d).", p))
				break
			}
		}
	}

	if len(fieldErrs) > 0 {
		// Pick a deterministic summary error message.
		order := []string{
			"name", "host", "ssh_user", "ssh_port", "auth_kind", "key_ref",
			"project", "remote_base", "domain", "domain2", "cert_email",
			"cf_token", "cf_token2", "bind_port", "dashboard_port",
			"vhost_http_port", "fpmu_port", "bind_udp_port", "vhost_https_port",
			"tcpmux_httpconnect_port", "nat_port_start", "nat_port_end",
			"max_ports_per_client", "dash_user", "dash_password",
		}
		for _, k := range order {
			if msg, ok := fieldErrs[k]; ok {
				return s, fieldErrs, errors.New(msg)
			}
		}
		for _, msg := range fieldErrs {
			return s, fieldErrs, errors.New(msg)
		}
	}

	return s, fieldErrs, nil
}

func orDefault(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

func friendlyDBErr(err error) string {
	if strings.Contains(err.Error(), "UNIQUE") {
		return "Đã tồn tại máy chủ với cùng địa chỉ host và project này."
	}
	return err.Error()
}
