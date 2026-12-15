// Package httpapi wires HTTP routes (pages + JSON API) to the backend.
package httpapi

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/auth"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/crypto"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/remote"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/store"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/web"
)

// Deps are the collaborators the HTTP layer needs.
type Deps struct {
	Render            *web.Renderer
	Store             *store.Store
	Auth              *auth.Manager
	Deployer          *remote.Deployer
	Sealer            *crypto.Sealer
	UpstreamTransport http.RoundTripper

	healthCache *fleetHealthCache
	deployJobs  *deployRegistry
}

// NewRouter builds the HTTP handler tree: public routes (login, static,
// health) plus a session-protected subtree for everything else.
func NewRouter(d Deps) http.Handler {
	if d.healthCache == nil {
		d.healthCache = newFleetHealthCache()
	}
	if d.deployJobs == nil {
		d.deployJobs = newDeployRegistry()
	}

	mux := http.NewServeMux()

	// Public.
	mux.Handle("GET /static/", web.StaticHandler())
	mux.HandleFunc("GET /healthz", healthz)
	mux.HandleFunc("GET /login", d.loginPage)
	mux.HandleFunc("POST /login", d.loginSubmit)

	// Protected subtree (session + CSRF enforced by Middleware).
	protected := http.NewServeMux()
	protected.HandleFunc("GET /{$}", d.index)
	protected.HandleFunc("GET /fleet/health", d.fleetHealth)
	protected.HandleFunc("POST /logout", d.logout)
	protected.HandleFunc("GET /change-password", d.changePasswordPage)
	protected.HandleFunc("POST /change-password", d.changePasswordSubmit)
	// Admin-only: server lifecycle, deploy, certs, DNS.
	protected.HandleFunc("GET /servers/new", requireAdmin(d.serverNew))
	protected.HandleFunc("POST /servers", requireAdmin(d.serverCreate))
	protected.HandleFunc("GET /servers/{id}/edit", requireAdmin(d.serverEdit))
	protected.HandleFunc("POST /servers/{id}", requireAdmin(d.serverUpdate))
	protected.HandleFunc("POST /servers/{id}/delete", requireAdmin(d.serverDelete))
	protected.HandleFunc("POST /servers/{id}/test-ssh", requireAdmin(d.testSSH))
	protected.HandleFunc("POST /servers/{id}/deploy", requireAdmin(d.deploy))
	protected.HandleFunc("GET /servers/{id}/deploy/stream", requireAdmin(d.deployStream))
	protected.HandleFunc("POST /servers/{id}/certs/issue", requireAdmin(d.certIssue))
	protected.HandleFunc("POST /servers/{id}/certs/refresh", requireAdmin(d.certRefresh))
	protected.HandleFunc("POST /servers/{id}/dns/cloudflare", requireAdmin(d.certPointDNS))
	protected.HandleFunc("POST /servers/{id}/certs/cloudflare", requireAdmin(d.certIssueCloudflare))
	// Manager-allowed on assigned sites: view + frp-user management.
	protected.HandleFunc("GET /servers/{id}", d.serverDetail)
	protected.HandleFunc("GET /servers/{id}/status", d.serverStatus)
	protected.HandleFunc("GET /servers/{id}/frp-users", d.frpUsersList)
	protected.HandleFunc("POST /servers/{id}/frp-users", d.frpUserAdd)
	protected.HandleFunc("POST /servers/{id}/frp-users/{uid}/rotate", d.frpUserRotate)
	protected.HandleFunc("POST /servers/{id}/frp-users/{uid}/delete", d.frpUserDelete)
	protected.HandleFunc("GET /servers/{id}/certs", d.certPanel)
	// Account management (admin-only).
	protected.HandleFunc("GET /accounts", requireAdmin(d.accountsPage))
	protected.HandleFunc("POST /accounts", requireAdmin(d.accountCreate))
	protected.HandleFunc("POST /accounts/{id}/delete", requireAdmin(d.accountDelete))
	protected.HandleFunc("POST /accounts/{id}/password", requireAdmin(d.accountPassword))
	protected.HandleFunc("POST /accounts/{id}/servers", requireAdmin(d.accountServers))
	protected.HandleFunc("POST /accounts/api-keys", requireAdmin(d.apiKeyCreate))
	protected.HandleFunc("POST /accounts/api-keys/{id}/delete", requireAdmin(d.apiKeyDelete))
	// JSON REST API (cookie session or Admin API key).
	protected.HandleFunc("GET /api/v1/whoami", d.apiWhoami)
	protected.HandleFunc("GET /api/v1/servers", d.apiServersList)
	protected.HandleFunc("GET /api/v1/servers/{id}", d.apiServerGet)
	protected.HandleFunc("GET /api/v1/servers/{id}/status", d.apiServerStatus)
	protected.HandleFunc("GET /api/v1/servers/{id}/proxies", requireAdminAPI(d.apiServerProxies))
	protected.HandleFunc("GET /api/v1/servers/{id}/frp-users", d.apiFrpUsersList)
	protected.HandleFunc("POST /api/v1/servers/{id}/frp-users", d.apiFrpUserAdd)
	protected.HandleFunc("POST /api/v1/servers/{id}/frp-users/{uid}/rotate", d.apiFrpUserRotate)
	protected.HandleFunc("DELETE /api/v1/servers/{id}/frp-users/{uid}", d.apiFrpUserDelete)
	protected.HandleFunc("POST /api/v1/servers/{id}/frp-users/{uid}/delete", d.apiFrpUserDelete)
	// frps dashboard reverse proxy (Basic-auth injected). /api/* is the frp
	// dashboard SPA's API namespace, unused by this admin UI.
	protected.HandleFunc("/dash/", requireAdmin(d.dashProxy))
	protected.HandleFunc("/api/", requireAdmin(d.dashProxy))
	mux.Handle("/", d.Auth.Middleware(protected))

	return logging(securityHeaders(mux))
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		if auth.RequestIsHTTPS(r) {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		if strings.HasPrefix(r.URL.Path, "/dash/") || (strings.HasPrefix(r.URL.Path, "/api/") && !strings.HasPrefix(r.URL.Path, "/api/v1/")) {
			h.Set("Content-Security-Policy", "frame-ancestors 'none'; object-src 'none'; base-uri 'none'")
		} else {
			h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
		}
		next.ServeHTTP(w, r)
	})
}

// requireAdmin rejects non-admin operators.
func requireAdmin(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !auth.IsAdmin(r) {
			http.Error(w, "forbidden — admin only", http.StatusForbidden)
			return
		}
		h(w, r)
	}
}

func healthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// serverCard is a dashboard row: a server plus its cert expiry & user count summary.
type serverCard struct {
	store.Server
	HasCert      bool
	CertDays     int
	HasCert2     bool
	Cert2Days    int
	FrpUserCount int
}

type indexView struct {
	Servers       []serverCard
	Total         int
	Ready         int
	CertWarnings  int
	Unprovisioned int
}

func (d Deps) index(w http.ResponseWriter, r *http.Request) {
	var servers []store.Server
	var err error
	if auth.IsAdmin(r) {
		servers, err = d.Store.ListServers()
	} else {
		servers, err = d.Store.ListServersForUser(auth.CurrentUserID(r))
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	userCounts, _ := d.Store.CountFrpUsersByServer()

	cards := make([]serverCard, 0, len(servers))
	view := indexView{Total: len(servers)}
	for _, s := range servers {
		card := serverCard{
			Server:       s,
			FrpUserCount: userCounts[s.ID],
		}
		if s.Domain != "" {
			if c, err := d.Store.GetCert(s.ID, s.Domain); err == nil {
				card.HasCert = true
				card.CertDays = c.DaysRemaining()
				if card.CertDays < 31 {
					view.CertWarnings++
				}
			}
		}
		if s.Domain2 != "" {
			if c2, err := d.Store.GetCert(s.ID, s.Domain2); err == nil {
				card.HasCert2 = true
				card.Cert2Days = c2.DaysRemaining()
				if card.Cert2Days < 31 {
					view.CertWarnings++
				}
			}
		}
		if s.Status == "ready" {
			view.Ready++
		} else {
			view.Unprovisioned++
		}
		cards = append(cards, card)
	}
	view.Servers = cards
	if err := d.Render.Render(w, "index.html", d.page(r, view)); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// logging is a tiny request logger; loopback-only tool, keep it simple.
func logging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r)
		log.Printf("%s %s -> %d (%s)", r.Method, r.URL.Path, sw.status, time.Since(start).Round(time.Millisecond))
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (s *statusWriter) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

// Flush lets SSE handlers stream through the wrapper.
func (s *statusWriter) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
