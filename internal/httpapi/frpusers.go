package httpapi

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"

	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/auth"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/store"
)

type cred struct {
	Username string
	Token    string
}

// frpUserRow is a user plus its decrypted token, for display.
type frpUserRow struct {
	store.FrpUser
	Token     string
	CanManage bool
}

type frpUsersView struct {
	Server    store.Server
	Users     []frpUserRow
	NewCred   *cred  // shown once after add/rotate (plaintext, unrecoverable later)
	Err       string // validation / permission / DB errors
	SyncErr   string // non-fatal remote sync warning
	CSRF      string
	CurrentID int64
}

// ServerAddr is the address frpc clients dial (domain if set, else host).
func (v frpUsersView) ServerAddr() string {
	if v.Server.Domain != "" {
		return v.Server.Domain
	}
	return v.Server.Host
}

// frpUsersList renders the user panel (GET, loaded via htmx on the detail page).
func (d Deps) frpUsersList(w http.ResponseWriter, r *http.Request) {
	s, ok := d.lookupServer(w, r)
	if !ok {
		return
	}
	d.renderFrpUsers(w, r, s, nil, "", "")
}

// frpUserAdd creates a user, syncs the remote tokens file and restarts fpmu.
func (d Deps) frpUserAdd(w http.ResponseWriter, r *http.Request) {
	s, ok := d.lookupServer(w, r)
	if !ok {
		return
	}
	username := strings.TrimSpace(r.PostFormValue("username"))
	token := strings.TrimSpace(r.PostFormValue("token"))
	if !validFrpName(username) {
		d.renderFrpUsers(w, r, s, nil, "Tên tài khoản chỉ được chứa chữ, số và ký tự . _ - (tối đa 64 ký tự).", "")
		return
	}
	if token != "" && !validFrpToken(token) {
		d.renderFrpUsers(w, r, s, nil, "Token không hợp lệ (không xuống dòng, '=' hoặc khoảng trắng).", "")
		return
	}
	if token == "" {
		token = randToken()
	}
	blob, err := d.Sealer.Seal([]byte(token))
	if err != nil {
		d.renderFrpUsers(w, r, s, nil, err.Error(), "")
		return
	}
	if _, err := d.Store.AddFrpUser(s.ID, username, blob, auth.CurrentUserID(r)); err != nil {
		msg := err.Error()
		if strings.Contains(msg, "UNIQUE") {
			msg = "Tên tài khoản này đã tồn tại trên máy chủ."
		}
		d.renderFrpUsers(w, r, s, nil, msg, "")
		return
	}
	syncErr := d.syncUsers(s)
	d.renderFrpUsers(w, r, s, &cred{Username: username, Token: token}, "", syncErr)
}

// frpUserRotate replaces a user's token.
func (d Deps) frpUserRotate(w http.ResponseWriter, r *http.Request) {
	s, ok := d.lookupServer(w, r)
	if !ok {
		return
	}
	u, ok := d.lookupFrpUser(w, r, s)
	if !ok {
		return
	}
	if !canManageFrpUser(r, u) {
		d.renderFrpUsers(w, r, s, nil, "Bạn chỉ được đổi token của FP user do mình tạo.", "")
		return
	}
	token := randToken()
	blob, err := d.Sealer.Seal([]byte(token))
	if err != nil {
		d.renderFrpUsers(w, r, s, nil, err.Error(), "")
		return
	}
	if err := d.Store.UpdateFrpToken(u.ID, blob); err != nil {
		d.renderFrpUsers(w, r, s, nil, err.Error(), "")
		return
	}
	syncErr := d.syncUsers(s)
	d.renderFrpUsers(w, r, s, &cred{Username: u.Username, Token: token}, "", syncErr)
}

// frpUserDelete removes a user.
func (d Deps) frpUserDelete(w http.ResponseWriter, r *http.Request) {
	s, ok := d.lookupServer(w, r)
	if !ok {
		return
	}
	u, ok := d.lookupFrpUser(w, r, s)
	if !ok {
		return
	}
	if !canManageFrpUser(r, u) {
		d.renderFrpUsers(w, r, s, nil, "Bạn chỉ được xóa FP user do mình tạo.", "")
		return
	}
	if err := d.Store.DeleteFrpUser(u.ID); err != nil {
		d.renderFrpUsers(w, r, s, nil, err.Error(), "")
		return
	}
	syncErr := d.syncUsers(s)
	d.renderFrpUsers(w, r, s, nil, "", syncErr)
}

// --- helpers ---

// syncUsers pushes tokens to the remote only when the server is deployed.
// Returns a user-facing warning on failure (non-fatal — DB is source of truth).
func (d Deps) syncUsers(s store.Server) string {
	if s.Status != "ready" {
		return "Đã lưu vào cơ sở dữ liệu. Máy chủ chưa triển khai — sẽ áp dụng ở lần Deploy tiếp theo."
	}
	if err := d.Deployer.SyncFrpUsers(s); err != nil {
		return "Đã lưu vào cơ sở dữ liệu, nhưng đồng bộ lên máy chủ thất bại: " + err.Error()
	}
	return ""
}

func (d Deps) renderFrpUsers(w http.ResponseWriter, r *http.Request, s store.Server, nc *cred, errMsg, syncErr string) {
	users, err := d.Store.ListFrpUsers(s.ID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	blobs, _ := d.Store.FrpTokenBlobs(s.ID)
	rows := make([]frpUserRow, 0, len(users))
	for _, u := range users {
		tok := ""
		manageable := canManageFrpUser(r, u)
		if manageable {
			if b, ok := blobs[u.Username]; ok {
				if pt, err := d.Sealer.Open(b); err == nil {
					tok = string(pt)
				}
			}
		}
		rows = append(rows, frpUserRow{FrpUser: u, Token: tok, CanManage: manageable})
	}
	view := frpUsersView{
		Server:    s,
		Users:     rows,
		NewCred:   nc,
		Err:       errMsg,
		SyncErr:   syncErr,
		CSRF:      auth.CSRFToken(r),
		CurrentID: auth.CurrentUserID(r),
	}
	if err := d.Render.RenderPartial(w, "_frpusers.html", view); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func canManageFrpUser(r *http.Request, u store.FrpUser) bool {
	return auth.IsAdmin(r) || (u.CreatedByID != 0 && u.CreatedByID == auth.CurrentUserID(r))
}

func (d Deps) lookupFrpUser(w http.ResponseWriter, r *http.Request, s store.Server) (store.FrpUser, bool) {
	uid, err := strconv.ParseInt(r.PathValue("uid"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return store.FrpUser{}, false
	}
	u, err := d.Store.GetFrpUser(uid)
	if err != nil || u.ServerID != s.ID {
		http.NotFound(w, r)
		return store.FrpUser{}, false
	}
	return u, true
}

func randToken() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
