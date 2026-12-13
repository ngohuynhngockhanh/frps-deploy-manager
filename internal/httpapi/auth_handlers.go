package httpapi

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"net/http"

	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/auth"
)

const loginCSRFCookie = "fdm_login_csrf"

// pageData is the common template payload: current user, CSRF token, and the
// page-specific payload in Data.
type pageData struct {
	User       string
	IsAdmin    bool
	MustChange bool
	CSRF       string
	Path       string
	Err        string
	Msg        string
	Data       any
}

func (d Deps) page(r *http.Request, data any) pageData {
	return pageData{
		User:       auth.CurrentUser(r),
		IsAdmin:    auth.IsAdmin(r),
		MustChange: auth.MustChangePassword(r),
		CSRF:       auth.CSRFToken(r),
		Path:       r.URL.Path,
		Data:       data,
	}
}

func newLoginCSRFToken() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func setLoginCSRFCookie(w http.ResponseWriter, r *http.Request, tok string) {
	http.SetCookie(w, &http.Cookie{
		Name:     loginCSRFCookie,
		Value:    tok,
		Path:     "/login",
		HttpOnly: true,
		Secure:   auth.RequestIsHTTPS(r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   600,
	})
}

func clearLoginCSRFCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     loginCSRFCookie,
		Value:    "",
		Path:     "/login",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}

func (d Deps) loginPage(w http.ResponseWriter, r *http.Request) {
	errMsg, okMsg := "", ""
	switch r.URL.Query().Get("err") {
	case "1":
		errMsg = "Tài khoản hoặc mật khẩu không đúng."
	case "rate":
		errMsg = "Đăng nhập sai quá nhiều lần. Vui lòng thử lại sau ít phút."
	case "csrf":
		errMsg = "Phiên xác thực đã hết hạn. Vui lòng thử lại."
	}
	if r.URL.Query().Get("changed") == "1" {
		okMsg = "Mật khẩu đã được cập nhật. Vui lòng đăng nhập lại bằng mật khẩu mới."
	}
	tok := newLoginCSRFToken()
	setLoginCSRFCookie(w, r, tok)
	if err := d.Render.Render(w, "login.html", pageData{CSRF: tok, Err: errMsg, Msg: okMsg}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (d Deps) loginSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Dữ liệu form không hợp lệ.", http.StatusBadRequest)
		return
	}
	c, _ := r.Cookie(loginCSRFCookie)
	formCSRF := r.PostFormValue("_csrf")
	if c == nil || c.Value == "" || formCSRF == "" ||
		subtle.ConstantTimeCompare([]byte(c.Value), []byte(formCSRF)) != 1 {
		tok := newLoginCSRFToken()
		setLoginCSRFCookie(w, r, tok)
		w.WriteHeader(http.StatusForbidden)
		_ = d.Render.Render(w, "login.html", pageData{
			CSRF: tok,
			Err:  "Phiên xác thực đã hết hạn hoặc thiếu mã CSRF. Vui lòng đăng nhập lại.",
		})
		return
	}

	username := r.PostFormValue("username")
	password := r.PostFormValue("password")

	token, _, err := d.Auth.Login(username, password, auth.ClientIP(r))
	if err != nil {
		if err == auth.ErrRateLimited {
			http.Redirect(w, r, "/login?err=rate", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/login?err=1", http.StatusSeeOther)
		return
	}
	clearLoginCSRFCookie(w)
	auth.SetSessionCookie(w, r, token)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (d Deps) logout(w http.ResponseWriter, r *http.Request) {
	d.Auth.Logout(auth.CookieValue(r))
	auth.ClearSessionCookie(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}
