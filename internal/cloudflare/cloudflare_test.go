package cloudflare

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNewClientTimeout(t *testing.T) {
	c := New("tok")
	if c.hc == nil || c.hc.Timeout != 30*time.Second {
		t.Fatalf("expected 30s default timeout, got %+v", c.hc)
	}
}

func TestZoneIDAndUpsertADeduplicates(t *testing.T) {
	var calls []string
	var deleted []string
	var updatedID string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.RequestURI())
		if r.Header.Get("Authorization") != "Bearer secret-tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			if r.URL.Query().Get("name") == "example.com" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true,
					"result":  []zone{{ID: "zone/1", Name: "example.com"}},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []zone{}})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/dns_records"):
			if r.URL.Query().Get("type") != "A" || r.URL.Query().Get("name") != "*.sub.example.com" {
				t.Errorf("unexpected query: %s", r.URL.RawQuery)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result": []dnsRecord{
					{ID: "rec-1", Type: "A", Name: "*.sub.example.com", Content: "1.1.1.1"},
					{ID: "rec-2", Type: "A", Name: "*.sub.example.com", Content: "2.2.2.2"},
					{ID: "rec-3", Type: "A", Name: "*.sub.example.com", Content: "3.3.3.3"},
				},
			})
		case r.Method == http.MethodPut:
			parts := strings.Split(r.URL.Path, "/")
			updatedID = parts[len(parts)-1]
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{}})
		case r.Method == http.MethodDelete:
			parts := strings.Split(r.URL.Path, "/")
			deleted = append(deleted, parts[len(parts)-1])
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{}})
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.String())
		}
	}))
	defer srv.Close()

	c := New("secret-tok")
	c.baseURL = srv.URL

	id, name, err := c.ZoneID("a.sub.example.com")
	if err != nil {
		t.Fatalf("ZoneID: %v", err)
	}
	if id != "zone/1" || name != "example.com" {
		t.Fatalf("ZoneID = (%q, %q), want (zone/1, example.com)", id, name)
	}

	if err := c.UpsertA(id, "*.sub.example.com", "9.9.9.9", false); err != nil {
		t.Fatalf("UpsertA: %v", err)
	}
	if updatedID != "rec-1" {
		t.Fatalf("updatedID = %q, want rec-1", updatedID)
	}
	if len(deleted) != 2 || deleted[0] != "rec-2" || deleted[1] != "rec-3" {
		t.Fatalf("deleted = %v, want [rec-2 rec-3]", deleted)
	}
	// Verify zone/1 was escaped in path.
	foundEscaped := false
	for _, call := range calls {
		if strings.Contains(call, "/zones/zone%2F1/dns_records") {
			foundEscaped = true
			break
		}
	}
	if !foundEscaped {
		t.Fatalf("expected escaped zone ID in requests, got %v", calls)
	}
}

func TestResponseSizeLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(strings.Repeat("x", maxResponseSize+1024)))
	}))
	defer srv.Close()

	c := New("tok")
	c.baseURL = srv.URL
	err := c.Verify()
	if err == nil {
		t.Fatal("expected error for oversized non-JSON response")
	}
}
