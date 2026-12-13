package httpapi

import (
	"encoding/base64"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"

	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/auth"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/store"
)

const dashCookieName = "fdm_dash_srv"

// dashProxy reverse-proxies a server's frps dashboard under /dash/{id}/ of the
// admin UI. Supporting /dash/{id}/ path routing and Referer lookup on /api/*
// before the fdm_dash_srv cookie fallback keeps multiple open server tabs from
// colliding on a single server ID.
func (d Deps) dashProxy(w http.ResponseWriter, r *http.Request) {
	// Entry link: /dash/?server=<id> redirects to /dash/<id>/ and sets fallback cookie.
	if sid := strings.TrimSpace(r.URL.Query().Get("server")); sid != "" {
		id, err := strconv.ParseInt(sid, 10, 64)
		if err != nil || id <= 0 {
			http.Error(w, "ID máy chủ không hợp lệ.", http.StatusBadRequest)
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     dashCookieName,
			Value:    strconv.FormatInt(id, 10),
			Path:     "/",
			HttpOnly: true,
			Secure:   auth.RequestIsHTTPS(r),
			SameSite: http.SameSiteStrictMode,
		})
		http.Redirect(w, r, "/dash/"+strconv.FormatInt(id, 10)+"/", http.StatusSeeOther)
		return
	}

	sid, upstreamPath, barePrefix := resolveDashTarget(r)
	if sid <= 0 {
		http.Error(w, "Chưa chọn dashboard máy chủ — hãy mở từ trang chi tiết máy chủ.", http.StatusBadRequest)
		return
	}
	if barePrefix {
		target := "/dash/" + strconv.FormatInt(sid, 10) + "/"
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, target, http.StatusSeeOther)
		return
	}

	s, err := d.Store.GetServer(sid)
	if err != nil || s.Status != "ready" || s.Domain == "" {
		http.Error(w, "Máy chủ chưa sẵn sàng hoặc chưa cấu hình domain.", http.StatusNotFound)
		return
	}
	if !d.canAccessServer(r, s.ID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	proxy, err := d.dashboardProxy(s, upstreamPath)
	if err != nil {
		http.Error(w, "Domain dashboard không hợp lệ.", http.StatusBadGateway)
		return
	}
	proxy.ServeHTTP(w, r)
}

// resolveDashTarget determines the target server ID and upstream request path.
// Order of precedence:
//  1. Explicit /dash/{id}/... path prefix (multi-tab safe)
//  2. Referer header containing /dash/{id}/... (for SPA /api/* calls from a tab)
//  3. fdm_dash_srv cookie fallback
func resolveDashTarget(r *http.Request) (sid int64, upstreamPath string, barePrefix bool) {
	if id, rest, bare, ok := parseDashPathID(r.URL.Path); ok {
		return id, rest, bare
	}
	if ref := r.Referer(); ref != "" {
		if u, err := url.Parse(ref); err == nil {
			if id, _, _, ok := parseDashPathID(u.Path); ok {
				return id, defaultUpstreamPath(r.URL.Path), false
			}
		}
	}
	if c, err := r.Cookie(dashCookieName); err == nil {
		if id, err := strconv.ParseInt(strings.TrimSpace(c.Value), 10, 64); err == nil && id > 0 {
			return id, defaultUpstreamPath(r.URL.Path), false
		}
	}
	return 0, "", false
}

// parseDashPathID extracts {id} from /dash/{id} or /dash/{id}/... paths.
func parseDashPathID(p string) (id int64, upstreamPath string, barePrefix bool, ok bool) {
	if !strings.HasPrefix(p, "/dash/") {
		return 0, "", false, false
	}
	rest := strings.TrimPrefix(p, "/dash/")
	seg, tail, hasSlash := strings.Cut(rest, "/")
	if seg == "" {
		return 0, "", false, false
	}
	parsed, err := strconv.ParseInt(seg, 10, 64)
	if err != nil || parsed <= 0 {
		return 0, "", false, false
	}
	if !hasSlash {
		return parsed, "/", true, true
	}
	return parsed, "/" + tail, false, true
}

func defaultUpstreamPath(p string) string {
	if strings.HasPrefix(p, "/dash") {
		out := strings.TrimPrefix(p, "/dash")
		if out == "" {
			return "/"
		}
		return out
	}
	if p == "" {
		return "/"
	}
	return p
}

// dashboardProxy proxies to the server's frps dashboard over its HTTPS domain,
// injecting Basic auth while stripping control-plane credentials/cookies and
// locking down response cookies and redirect targets.
func (d Deps) dashboardProxy(s store.Server, upstreamPath string) (*httputil.ReverseProxy, error) {
	target, err := url.Parse("https://" + s.Domain)
	if err != nil || target.Host == "" {
		return nil, http.ErrNotSupported
	}
	cred := base64.StdEncoding.EncodeToString([]byte(s.DashUser + ":" + s.DashPassword))
	dashBase := "/dash/" + strconv.FormatInt(s.ID, 10)

	return &httputil.ReverseProxy{
		Transport: d.upstreamTransport(),
		Director: func(req *http.Request) {
			req.URL.Scheme = target.Scheme
			req.URL.Host = target.Host
			req.Host = target.Host
			req.Header.Del("Cookie")
			req.Header.Del("X-CSRF-Token")
			req.Header.Del("Authorization")
			req.Header.Set("Authorization", "Basic "+cred)
			if upstreamPath != "" {
				req.URL.Path = upstreamPath
				req.URL.RawPath = ""
			} else {
				req.URL.Path = defaultUpstreamPath(req.URL.Path)
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Del("Set-Cookie")
			// Keep control-plane security headers authoritative.
			resp.Header.Del("Content-Security-Policy")
			resp.Header.Del("X-Frame-Options")
			resp.Header.Del("X-Content-Type-Options")
			resp.Header.Del("Referrer-Policy")
			resp.Header.Del("Strict-Transport-Security")

			loc := resp.Header.Get("Location")
			if loc == "" {
				return nil
			}
			u, err := url.Parse(loc)
			if err != nil {
				resp.Header.Set("Location", dashBase+"/")
				return nil
			}
			if u.Host != "" && !strings.EqualFold(u.Host, target.Host) {
				resp.Header.Set("Location", dashBase+"/")
				return nil
			}
			if strings.EqualFold(u.Host, target.Host) {
				u.Scheme, u.Host = "", ""
			}
			if u.Host == "" && strings.HasPrefix(u.Path, "/") &&
				!strings.HasPrefix(u.Path, dashBase) && !strings.HasPrefix(u.Path, "/api") {
				if strings.HasPrefix(u.Path, "/dash") {
					u.Path = strings.TrimPrefix(u.Path, "/dash")
					if u.Path == "" {
						u.Path = "/"
					}
				}
				u.Path = dashBase + u.Path
			}
			resp.Header.Set("Location", u.String())
			return nil
		},
	}, nil
}
