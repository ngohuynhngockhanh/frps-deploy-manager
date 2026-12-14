package cloudflare

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestVerifyAndZoneIDErrors(t *testing.T) {
	t.Run("verify success and api error", func(t *testing.T) {
		var fail bool
		var emptyErrs bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if fail {
				if emptyErrs {
					_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []any{}})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": false,
					"errors": []map[string]any{
						{"code": 1000, "message": "invalid token"},
						{"code": 1001, "message": "expired"},
					},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{"status": "active"}})
		}))
		defer srv.Close()

		c := &Client{token: "tok", baseURL: srv.URL} // also exercises nil hc fallback
		if err := c.Verify(); err != nil {
			t.Fatalf("Verify success failed: %v", err)
		}

		fail = true
		err := c.Verify()
		if err == nil || !strings.Contains(err.Error(), "invalid token") || !strings.Contains(err.Error(), "expired") {
			t.Fatalf("expected errString with both errors, got %v", err)
		}

		emptyErrs = true
		err = c.Verify()
		if err == nil || !strings.Contains(err.Error(), "unknown error") {
			t.Fatalf("expected unknown error, got %v", err)
		}
	})

	t.Run("zone not found and api error", func(t *testing.T) {
		var walked []string
		var mode string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			walked = append(walked, r.URL.Query().Get("name"))
			switch mode {
			case "api-err":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": false,
					"errors":  []map[string]any{{"code": 9109, "message": "Unauthorized"}},
				})
			case "bad-result":
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": "not-an-array"})
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []zone{}})
			}
		}))
		defer srv.Close()

		c := New("tok")
		c.baseURL = srv.URL

		_, _, err := c.ZoneID("a.b.c.example.com")
		if err == nil || !strings.Contains(err.Error(), "no Cloudflare zone found") {
			t.Fatalf("expected zone not found error, got %v", err)
		}
		if len(walked) != 4 || walked[0] != "a.b.c.example.com" || walked[1] != "b.c.example.com" || walked[2] != "c.example.com" || walked[3] != "example.com" {
			t.Fatalf("unexpected subdomain walk: %v", walked)
		}

		mode = "api-err"
		if _, _, err := c.ZoneID("sub.example.com"); err == nil || !strings.Contains(err.Error(), "Unauthorized") {
			t.Fatalf("expected Unauthorized api error, got %v", err)
		}

		mode = "bad-result"
		if _, _, err := c.ZoneID("sub.example.com"); err == nil {
			t.Fatal("expected json unmarshal error for bad zone result")
		}
	})
}

func TestUpsertACreateAndErrorPaths(t *testing.T) {
	t.Run("creates record when 0 exist", func(t *testing.T) {
		var posted dnsRecord
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.Method {
			case http.MethodGet:
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []dnsRecord{}})
			case http.MethodPost:
				if err := json.NewDecoder(r.Body).Decode(&posted); err != nil {
					t.Fatal(err)
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": posted})
			default:
				t.Fatalf("unexpected method %s", r.Method)
			}
		}))
		defer srv.Close()

		c := New("tok")
		c.baseURL = srv.URL
		if err := c.UpsertA("z1", "app.example.com", "203.0.113.10", false); err != nil {
			t.Fatalf("UpsertA create: %v", err)
		}
		if posted.Type != "A" || posted.Name != "app.example.com" || posted.Content != "203.0.113.10" || posted.TTL != 120 || posted.Proxied {
			t.Fatalf("unexpected posted record: %+v", posted)
		}
	})

	t.Run("error on get, put, delete duplicate, and bad json", func(t *testing.T) {
		var phase string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodGet && phase == "get-err":
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []any{map[string]any{"message": "get failed"}}})
			case r.Method == http.MethodGet && phase == "bad-json":
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": 123})
			case r.Method == http.MethodGet:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true,
					"result": []dnsRecord{
						{ID: "r1", Type: "A", Name: "x.example.com", Content: "1.1.1.1"},
						{ID: "r2", Type: "A", Name: "x.example.com", Content: "2.2.2.2"},
					},
				})
			case r.Method == http.MethodPut && phase == "put-err":
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []any{map[string]any{"message": "put failed"}}})
			case r.Method == http.MethodPut:
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{}})
			case r.Method == http.MethodDelete && phase == "del-err":
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []any{map[string]any{"message": "del failed"}}})
			}
		}))
		defer srv.Close()

		c := New("tok")
		c.baseURL = srv.URL

		phase = "get-err"
		if err := c.UpsertA("z1", "x.example.com", "1.2.3.4", false); err == nil || !strings.Contains(err.Error(), "get failed") {
			t.Fatalf("expected get failed, got %v", err)
		}
		phase = "bad-json"
		if err := c.UpsertA("z1", "x.example.com", "1.2.3.4", false); err == nil {
			t.Fatal("expected unmarshal error on bad dns_records result")
		}
		phase = "put-err"
		if err := c.UpsertA("z1", "x.example.com", "1.2.3.4", false); err == nil || !strings.Contains(err.Error(), "put failed") {
			t.Fatalf("expected put failed, got %v", err)
		}
		phase = "del-err"
		if err := c.UpsertA("z1", "x.example.com", "1.2.3.4", false); err == nil || !strings.Contains(err.Error(), "delete duplicate A record r2") {
			t.Fatalf("expected delete duplicate error, got %v", err)
		}
	})
}

func TestHTTPFailuresAnd2MiBTruncation(t *testing.T) {
	// Valid JSON prefix > 2 MiB gets truncated at maxResponseSize so unmarshal fails and truncate() runs.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"success":true,"result":"` + strings.Repeat("a", maxResponseSize+1024) + `"}`))
	}))
	c := New("tok")
	c.baseURL = srv.URL
	err := c.Verify()
	if err == nil || !strings.Contains(err.Error(), "bad response (502)") || !strings.Contains(err.Error(), "…") {
		t.Fatalf("expected truncated 502 bad response error, got %v", err)
	}
	srv.Close()

	// Transport failure after server closed.
	if err := c.Verify(); err == nil {
		t.Fatal("expected HTTP transport error against closed server")
	}

	// Invalid URL triggers http.NewRequest error.
	badClient := New("tok")
	badClient.baseURL = "http://[::1]:badport"
	if err := badClient.Verify(); err == nil {
		t.Fatal("expected error for invalid baseURL")
	}

	// endpoint default when baseURL is empty.
	def := New("tok")
	if got := def.endpoint("/zones"); got != apiBase+"/zones" {
		t.Fatalf("default endpoint = %q, want %q", got, apiBase+"/zones")
	}
}
