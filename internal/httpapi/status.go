package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/auth"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/store"
)

const fleetCacheTTL = 15 * time.Second

type serverLiveStatus struct {
	Online          bool
	Error           string
	Version         string
	ClientCounts    int64
	CurConns        int64
	TotalTrafficIn  int64
	TotalTrafficOut int64
	ProxyTypeCounts map[string]int64
	AllowPorts      string
}

func (s serverLiveStatus) TrafficOutHuman() string {
	return formatBytes(s.TotalTrafficOut)
}

func formatBytes(b int64) string {
	if b < 1024 {
		return fmt.Sprintf("%d B", b)
	}
	units := []string{"KB", "MB", "GB", "TB"}
	val := float64(b)
	for _, u := range units {
		val /= 1024
		if val < 1024 || u == units[len(units)-1] {
			if val >= 100 {
				return fmt.Sprintf("%.0f %s", val, u)
			}
			return fmt.Sprintf("%.1f %s", val, u)
		}
	}
	return fmt.Sprintf("%d B", b)
}

func (d Deps) serverStatus(w http.ResponseWriter, r *http.Request) {
	s, ok := d.lookupServer(w, r)
	if !ok {
		return
	}
	status := d.fetchServerStatus(r.Context(), s)
	if err := d.Render.RenderPartial(w, "_status.html", status); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (d Deps) fetchServerStatus(parent context.Context, s store.Server) serverLiveStatus {
	if s.Domain == "" {
		return serverLiveStatus{Error: "Chưa cấu hình domain để đọc trạng thái trực tiếp."}
	}
	ctx, cancel := context.WithTimeout(parent, 6*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+s.Domain+"/api/serverinfo", nil)
	if err != nil {
		return serverLiveStatus{Error: err.Error()}
	}
	req.SetBasicAuth(s.DashUser, s.DashPassword)
	client := d.upstreamHTTPClient(6 * time.Second)
	resp, err := client.Do(req)
	if err != nil {
		return serverLiveStatus{Error: "Không kết nối được FRPS dashboard."}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return serverLiveStatus{Error: fmt.Sprintf("FRPS dashboard trả về HTTP %d.", resp.StatusCode)}
	}
	var payload struct {
		Version         string           `json:"version"`
		ClientCounts    int64            `json:"clientCounts"`
		CurConns        int64            `json:"curConns"`
		TotalTrafficIn  int64            `json:"totalTrafficIn"`
		TotalTrafficOut int64            `json:"totalTrafficOut"`
		ProxyTypeCounts map[string]int64 `json:"proxyTypeCount"`
		AllowPorts      string           `json:"allowPortsStr"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&payload); err != nil {
		return serverLiveStatus{Error: "Dữ liệu trạng thái FRPS không hợp lệ."}
	}
	return serverLiveStatus{
		Online: true, Version: payload.Version, ClientCounts: payload.ClientCounts,
		CurConns: payload.CurConns, TotalTrafficIn: payload.TotalTrafficIn,
		TotalTrafficOut: payload.TotalTrafficOut, ProxyTypeCounts: payload.ProxyTypeCounts,
		AllowPorts: payload.AllowPorts,
	}
}

// --- Fleet health endpoint + 15s cache ---

type fleetServerHealth struct {
	ServerID        int64  `json:"serverId"`
	State           string `json:"state"` // online | offline | unprovisioned
	Online          bool   `json:"online"`
	Version         string `json:"version,omitempty"`
	ClientCounts    int64  `json:"clientCounts"`
	CurConns        int64  `json:"curConns"`
	ProxyCount      int64  `json:"proxyCount"`
	TotalTrafficOut int64  `json:"totalTrafficOut"`
	TrafficOutHuman string `json:"trafficOutHuman"`
	Error           string `json:"error,omitempty"`
}

type fleetSummaryHealth struct {
	Online          int    `json:"online"`
	Offline         int    `json:"offline"`
	Unprovisioned   int    `json:"unprovisioned"`
	TotalClients    int64  `json:"totalClients"`
	TotalConns      int64  `json:"totalConns"`
	TotalProxies    int64  `json:"totalProxies"`
	TotalTrafficOut int64  `json:"totalTrafficOut"`
	TrafficOutHuman string `json:"trafficOutHuman"`
}

type fleetHealthResponse struct {
	Servers map[int64]fleetServerHealth `json:"servers"`
	Summary fleetSummaryHealth          `json:"summary"`
}

type fleetCacheEntry struct {
	domain    string
	status    string
	health    fleetServerHealth
	fetchedAt time.Time
}

type fleetHealthCache struct {
	mu      sync.Mutex
	entries map[int64]fleetCacheEntry
}

func newFleetHealthCache() *fleetHealthCache {
	return &fleetHealthCache{entries: make(map[int64]fleetCacheEntry)}
}

func (c *fleetHealthCache) get(s store.Server, now time.Time) (fleetServerHealth, bool) {
	if c == nil {
		return fleetServerHealth{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.entries[s.ID]
	if !ok || ent.domain != s.Domain || ent.status != s.Status || now.Sub(ent.fetchedAt) > fleetCacheTTL {
		return fleetServerHealth{}, false
	}
	return ent.health, true
}

func (c *fleetHealthCache) set(s store.Server, h fleetServerHealth, now time.Time) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[s.ID] = fleetCacheEntry{
		domain:    s.Domain,
		status:    s.Status,
		health:    h,
		fetchedAt: now,
	}
}

func (d Deps) fleetHealth(w http.ResponseWriter, r *http.Request) {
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

	results := make([]fleetServerHealth, len(servers))
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	now := time.Now()

	for i, s := range servers {
		if s.Status != "ready" || s.Domain == "" {
			results[i] = fleetServerHealth{
				ServerID:        s.ID,
				State:           "unprovisioned",
				TrafficOutHuman: "0 B",
			}
			continue
		}
		if cached, ok := d.healthCache.get(s, now); ok {
			results[i] = cached
			continue
		}
		wg.Add(1)
		go func(idx int, srv store.Server) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-r.Context().Done():
				results[idx] = fleetServerHealth{
					ServerID:        srv.ID,
					State:           "offline",
					TrafficOutHuman: "0 B",
					Error:           "Đã hủy kiểm tra.",
				}
				return
			}
			live := d.fetchServerStatus(r.Context(), srv)
			var proxies int64
			for _, cnt := range live.ProxyTypeCounts {
				proxies += cnt
			}
			h := fleetServerHealth{
				ServerID:        srv.ID,
				Online:          live.Online,
				Version:         live.Version,
				ClientCounts:    live.ClientCounts,
				CurConns:        live.CurConns,
				ProxyCount:      proxies,
				TotalTrafficOut: live.TotalTrafficOut,
				TrafficOutHuman: formatBytes(live.TotalTrafficOut),
				Error:           live.Error,
			}
			if live.Online {
				h.State = "online"
			} else {
				h.State = "offline"
			}
			d.healthCache.set(srv, h, time.Now())
			results[idx] = h
		}(i, s)
	}
	wg.Wait()

	resp := fleetHealthResponse{
		Servers: make(map[int64]fleetServerHealth, len(results)),
	}
	for _, h := range results {
		resp.Servers[h.ServerID] = h
		switch h.State {
		case "online":
			resp.Summary.Online++
		case "offline":
			resp.Summary.Offline++
		default:
			resp.Summary.Unprovisioned++
		}
		resp.Summary.TotalClients += h.ClientCounts
		resp.Summary.TotalConns += h.CurConns
		resp.Summary.TotalProxies += h.ProxyCount
		resp.Summary.TotalTrafficOut += h.TotalTrafficOut
	}
	resp.Summary.TrafficOutHuman = formatBytes(resp.Summary.TotalTrafficOut)
	writeJSON(w, http.StatusOK, resp)
}
