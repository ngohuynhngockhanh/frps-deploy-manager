package httpapi

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/auth"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/crypto"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/store"
)

type accountRow struct {
	store.AppUser
	ServerIDs map[int64]bool
}

type newAPIKeyBanner struct {
	Name   string
	RawKey string
}

type accountsView struct {
	Accounts  []accountRow
	Servers   []store.Server // all sites, for assignment checkboxes
	APIKeys   []store.APIKey
	NewAPIKey *newAPIKeyBanner
	Err       string
	Msg       string
}

func requireInteractiveSession(w http.ResponseWriter, r *http.Request) bool {
	if auth.IsAPIKeyAuth(r) {
		http.Error(w, "forbidden — interactive admin session required", http.StatusForbidden)
		return false
	}
	return true
}

func (d Deps) accountsPage(w http.ResponseWriter, r *http.Request) {
	d.renderAccounts(w, r, nil, "", "")
}

func (d Deps) accountCreate(w http.ResponseWriter, r *http.Request) {
	if !requireInteractiveSession(w, r) {
		return
	}
	_ = r.ParseForm()
	username := strings.TrimSpace(r.PostFormValue("username"))
	password := r.PostFormValue("password")
	// The seeded root account is the only admin. All accounts created through
	// the UI/API are site-scoped managers, regardless of submitted form data.
	role := store.RoleManager
	if username == "" || len(password) < 8 {
		d.renderAccounts(w, r, nil, "Tên đăng nhập là bắt buộc và mật khẩu phải có ít nhất 8 ký tự.", "")
		return
	}
	if hasControlChars(username) || strings.ContainsAny(username, " \t") {
		d.renderAccounts(w, r, nil, "Tên đăng nhập không được chứa khoảng trắng hoặc ký tự điều khiển.", "")
		return
	}
	hash, err := crypto.HashPassword(password)
	if err != nil {
		d.renderAccounts(w, r, nil, err.Error(), "")
		return
	}
	u, err := d.Store.CreateAppUser(username, hash, role, true) // force change of the admin-set temp password
	if err != nil {
		msg := err.Error()
		if strings.Contains(msg, "UNIQUE") {
			msg = "Tên đăng nhập này đã tồn tại."
		}
		d.renderAccounts(w, r, nil, msg, "")
		return
	}
	if role == store.RoleManager {
		_ = d.Store.SetUserServers(u.ID, formServerIDs(r))
	}
	d.renderAccounts(w, r, nil, "", "Đã tạo tài khoản "+username+".")
}

func (d Deps) accountDelete(w http.ResponseWriter, r *http.Request) {
	if !requireInteractiveSession(w, r) {
		return
	}
	id := parseInt64(r.PathValue("id"))
	// Don't allow deleting yourself.
	if id == auth.CurrentUserID(r) {
		d.renderAccounts(w, r, nil, "Bạn không thể tự xóa tài khoản của chính mình.", "")
		return
	}
	u, err := d.Store.GetAppUser(id)
	if err != nil {
		d.renderAccounts(w, r, nil, "Không tìm thấy tài khoản.", "")
		return
	}
	if u.Role == store.RoleAdmin {
		d.renderAccounts(w, r, nil, "Không thể xóa tài khoản quản trị gốc.", "")
		return
	}
	if err := d.Store.DeleteAppUser(id); err != nil {
		d.renderAccounts(w, r, nil, err.Error(), "")
		return
	}
	d.Auth.InvalidateUser(u.Username)
	d.renderAccounts(w, r, nil, "", "Đã xóa tài khoản "+u.Username+".")
}

func (d Deps) accountPassword(w http.ResponseWriter, r *http.Request) {
	if !requireInteractiveSession(w, r) {
		return
	}
	id := parseInt64(r.PathValue("id"))
	u, err := d.Store.GetAppUser(id)
	if err != nil {
		d.renderAccounts(w, r, nil, "Không tìm thấy tài khoản.", "")
		return
	}
	pw := r.PostFormValue("password")
	if len(pw) < 8 {
		d.renderAccounts(w, r, nil, "Mật khẩu phải có ít nhất 8 ký tự.", "")
		return
	}
	hash, err := crypto.HashPassword(pw)
	if err != nil {
		d.renderAccounts(w, r, nil, err.Error(), "")
		return
	}
	if err := d.Store.SetAppUserPassword(id, hash); err != nil {
		d.renderAccounts(w, r, nil, err.Error(), "")
		return
	}
	d.Auth.InvalidateUser(u.Username)
	d.renderAccounts(w, r, nil, "", "Đã cập nhật mật khẩu cho "+u.Username+".")
}

func (d Deps) accountServers(w http.ResponseWriter, r *http.Request) {
	if !requireInteractiveSession(w, r) {
		return
	}
	_ = r.ParseForm()
	id := parseInt64(r.PathValue("id"))
	if _, err := d.Store.GetAppUser(id); err != nil {
		d.renderAccounts(w, r, nil, "Không tìm thấy tài khoản.", "")
		return
	}
	if err := d.Store.SetUserServers(id, formServerIDs(r)); err != nil {
		d.renderAccounts(w, r, nil, err.Error(), "")
		return
	}
	d.renderAccounts(w, r, nil, "", "Đã cập nhật phạm vi site.")
}

func (d Deps) apiKeyCreate(w http.ResponseWriter, r *http.Request) {
	if !requireInteractiveSession(w, r) {
		return
	}
	_ = r.ParseForm()
	name := strings.TrimSpace(r.PostFormValue("name"))
	if !store.ValidAPIKeyName(name) {
		d.renderAccounts(w, r, nil, "Tên API key chỉ được chứa chữ, số và ký tự . _ - (1–64 ký tự).", "")
		return
	}
	ak, rawKey, err := d.Store.CreateAPIKey(name, auth.CurrentUserID(r))
	if err != nil {
		msg := err.Error()
		if strings.Contains(msg, "UNIQUE") {
			msg = "Tên API key này đã tồn tại."
		}
		d.renderAccounts(w, r, nil, msg, "")
		return
	}
	d.renderAccounts(w, r, &newAPIKeyBanner{Name: ak.Name, RawKey: rawKey}, "", "Đã tạo Admin API key "+ak.Name+".")
}

func (d Deps) apiKeyDelete(w http.ResponseWriter, r *http.Request) {
	if !requireInteractiveSession(w, r) {
		return
	}
	id := parseInt64(r.PathValue("id"))
	if err := d.Store.DeleteAPIKey(id); err != nil {
		d.renderAccounts(w, r, nil, "Không tìm thấy API key.", "")
		return
	}
	d.renderAccounts(w, r, nil, "", "Đã thu hồi API key.")
}

func (d Deps) renderAccounts(w http.ResponseWriter, r *http.Request, newKey *newAPIKeyBanner, errMsg, okMsg string) {
	users, err := d.Store.ListAppUsers()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	servers, _ := d.Store.ListServers()
	apiKeys, _ := d.Store.ListAPIKeys()
	rows := make([]accountRow, 0, len(users))
	for _, u := range users {
		ids, _ := d.Store.UserServerIDs(u.ID)
		rows = append(rows, accountRow{AppUser: u, ServerIDs: ids})
	}
	view := accountsView{Accounts: rows, Servers: servers, APIKeys: apiKeys, NewAPIKey: newKey, Err: errMsg, Msg: okMsg}
	if err := d.Render.Render(w, "accounts.html", d.page(r, view)); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// changePasswordPage / changePasswordSubmit let any operator (esp. one forced
// by must_change_password) set a new password.
func (d Deps) changePasswordPage(w http.ResponseWriter, r *http.Request) {
	d.renderChangePassword(w, r, http.StatusOK, "")
}

func (d Deps) changePasswordSubmit(w http.ResponseWriter, r *http.Request) {
	mustChange := auth.MustChangePassword(r)
	curPw := r.PostFormValue("current_password")
	if !mustChange {
		u, err := d.Store.GetAppUser(auth.CurrentUserID(r))
		if err != nil {
			d.renderChangePassword(w, r, http.StatusInternalServerError, "Không thể xác minh tài khoản hiện tại.")
			return
		}
		ok, err := crypto.VerifyPassword(curPw, u.PwHash)
		if err != nil || !ok || curPw == "" {
			d.renderChangePassword(w, r, http.StatusForbidden, "Mật khẩu hiện tại không đúng.")
			return
		}
	}

	pw := r.PostFormValue("password")
	if len(pw) < 8 {
		d.renderChangePassword(w, r, http.StatusBadRequest, "Mật khẩu mới phải có ít nhất 8 ký tự.")
		return
	}
	if !mustChange && curPw == pw {
		d.renderChangePassword(w, r, http.StatusBadRequest, "Mật khẩu mới phải khác mật khẩu hiện tại.")
		return
	}
	if pw != r.PostFormValue("confirm") {
		d.renderChangePassword(w, r, http.StatusBadRequest, "Mật khẩu nhập lại không khớp.")
		return
	}
	hash, err := crypto.HashPassword(pw)
	if err != nil {
		d.renderChangePassword(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	if err := d.Store.SetAppUserPassword(auth.CurrentUserID(r), hash); err != nil {
		d.renderChangePassword(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	// Revoke ALL active sessions for this user and force re-login.
	d.Auth.InvalidateUser(auth.CurrentUser(r))
	auth.ClearSessionCookie(w)
	http.Redirect(w, r, "/login?changed=1", http.StatusSeeOther)
}

func (d Deps) renderChangePassword(w http.ResponseWriter, r *http.Request, code int, errMsg string) {
	if code != http.StatusOK {
		w.WriteHeader(code)
	}
	if err := d.Render.Render(w, "change_password.html", d.page(r, errMsg)); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func formServerIDs(r *http.Request) []int64 {
	var ids []int64
	for _, v := range r.PostForm["servers"] {
		if id := parseInt64(v); id != 0 {
			ids = append(ids, id)
		}
	}
	return ids
}

func parseInt64(s string) int64 {
	n, _ := strconv.ParseInt(s, 10, 64)
	return n
}
