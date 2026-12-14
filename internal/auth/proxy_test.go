package auth

import (
	"crypto/tls"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTrustedLoopbackProxyHeaders(t *testing.T) {
	r := httptest.NewRequest("GET", "http://example.test/", nil)
	r.RemoteAddr = "127.0.0.1:12345"
	r.Header.Set("X-Forwarded-For", "203.0.113.9")
	r.Header.Set("X-Forwarded-Proto", "https")
	if got := ClientIP(r); got != "203.0.113.9" {
		t.Fatalf("ClientIP = %q", got)
	}
	w := httptest.NewRecorder()
	SetSessionCookie(w, r, "token")
	if cookie := w.Header().Get("Set-Cookie"); !strings.Contains(cookie, "Secure") {
		t.Fatalf("expected Secure cookie, got %q", cookie)
	}
}

func TestUntrustedProxyHeadersAreIgnored(t *testing.T) {
	r := httptest.NewRequest("GET", "http://example.test/", nil)
	r.RemoteAddr = "198.51.100.4:12345"
	r.Header.Set("X-Forwarded-For", "203.0.113.9")
	r.Header.Set("X-Forwarded-Proto", "https")
	if got := ClientIP(r); got != "198.51.100.4" {
		t.Fatalf("ClientIP = %q", got)
	}
	w := httptest.NewRecorder()
	SetSessionCookie(w, r, "token")
	if cookie := w.Header().Get("Set-Cookie"); strings.Contains(cookie, "Secure") {
		t.Fatalf("did not expect Secure from spoofed proxy headers, got %q", cookie)
	}
}

func TestXForwardedForRightToLeftAntiSpoof(t *testing.T) {
	t.Setenv("FDM_TRUSTED_PROXIES", "10.10.0.0/24")

	r := httptest.NewRequest("GET", "http://example.test/", nil)
	r.RemoteAddr = "127.0.0.1:12345"
	r.Header.Set("X-Forwarded-For", "198.51.100.99, 203.0.113.9")
	if got := ClientIP(r); got != "203.0.113.9" {
		t.Fatalf("ClientIP = %q, want 203.0.113.9", got)
	}

	r2 := httptest.NewRequest("GET", "http://example.test/", nil)
	r2.RemoteAddr = "[::1]:12345"
	r2.Header.Set("X-Forwarded-For", "198.51.100.99, 203.0.113.9, 10.10.0.5")
	if got := ClientIP(r2); got != "203.0.113.9" {
		t.Fatalf("ClientIP with trusted hop = %q, want 203.0.113.9", got)
	}

	// Garbage rightmost XFF entry falls back to peer IP instead of trusting leftmost.
	r3 := httptest.NewRequest("GET", "http://example.test/", nil)
	r3.RemoteAddr = "127.0.0.1:12345"
	r3.Header.Set("X-Forwarded-For", "203.0.113.9, not-an-ip")
	if got := ClientIP(r3); got != "127.0.0.1" {
		t.Fatalf("ClientIP with invalid XFF = %q, want 127.0.0.1", got)
	}
}

func TestLocalInterfaceAndEnvTrustedProxies(t *testing.T) {
	t.Setenv("FDM_TRUSTED_PROXIES", "10.20.30.40, 172.16.10.0/24")

	r := httptest.NewRequest("GET", "http://example.test/", nil)
	r.RemoteAddr = "172.16.10.9:5555"
	r.Header.Set("X-Forwarded-For", "203.0.113.50")
	if got := ClientIP(r); got != "203.0.113.50" {
		t.Fatalf("ClientIP via FDM_TRUSTED_PROXIES CIDR = %q", got)
	}

	// External / other peer IP not in local interfaces or env must be rejected.
	r2 := httptest.NewRequest("GET", "http://example.test/", nil)
	r2.RemoteAddr = "192.0.2.55:5555"
	r2.Header.Set("X-Forwarded-For", "203.0.113.50")
	if got := ClientIP(r2); got != "192.0.2.55" {
		t.Fatalf("ClientIP from untrusted peer = %q", got)
	}

	// Any local interface IP cached at init is trusted.
	for addr := range localInterfaceIPs {
		if addr.IsLoopback() {
			continue
		}
		req := httptest.NewRequest("GET", "http://example.test/", nil)
		if addr.Is6() {
			req.RemoteAddr = "[" + addr.String() + "]:4444"
		} else {
			req.RemoteAddr = addr.String() + ":4444"
		}
		req.Header.Set("X-Forwarded-For", "203.0.113.77")
		if got := ClientIP(req); got != "203.0.113.77" {
			t.Fatalf("local interface IP %s should be trusted, got %q", addr, got)
		}
		break
	}
}

func TestRequestIsHTTPS(t *testing.T) {
	rPlain := httptest.NewRequest("GET", "http://example.test/", nil)
	rPlain.RemoteAddr = "198.51.100.4:1234"
	rPlain.Header.Set("X-Forwarded-Proto", "https")
	if RequestIsHTTPS(rPlain) {
		t.Fatal("expected false for untrusted X-Forwarded-Proto")
	}

	rTLS := httptest.NewRequest("GET", "https://example.test/", nil)
	rTLS.RemoteAddr = "198.51.100.4:1234"
	rTLS.TLS = &tls.ConnectionState{}
	if !RequestIsHTTPS(rTLS) {
		t.Fatal("expected true when r.TLS is set")
	}

	rTrusted := httptest.NewRequest("GET", "http://example.test/", nil)
	rTrusted.RemoteAddr = "127.0.0.1:1234"
	rTrusted.Header.Set("X-Forwarded-Proto", "https")
	if !RequestIsHTTPS(rTrusted) {
		t.Fatal("expected true for loopback X-Forwarded-Proto=https")
	}

	t.Setenv("FDM_COOKIE_SECURE", "1")
	if !RequestIsHTTPS(rPlain) {
		t.Fatal("expected true when FDM_COOKIE_SECURE=1")
	}
}

func TestProxyEdgeCases(t *testing.T) {
	t.Setenv("FDM_TRUSTED_PROXIES", " , invalid-cidr/99, 10.20.30.40 ")

	// RemoteAddr without port and exact IP match in FDM_TRUSTED_PROXIES.
	r := httptest.NewRequest("GET", "http://example.test/", nil)
	r.RemoteAddr = "10.20.30.40"
	r.Header.Set("X-Forwarded-For", " , 203.0.113.15, ")
	if got := ClientIP(r); got != "203.0.113.15" {
		t.Fatalf("ClientIP = %q, want 203.0.113.15", got)
	}

	// All XFF hops are trusted proxies -> falls back to peer host.
	rAllTrusted := httptest.NewRequest("GET", "http://example.test/", nil)
	rAllTrusted.RemoteAddr = "127.0.0.1:8080"
	rAllTrusted.Header.Set("X-Forwarded-For", "127.0.0.1, 10.20.30.40")
	if got := ClientIP(rAllTrusted); got != "127.0.0.1" {
		t.Fatalf("ClientIP all trusted = %q, want 127.0.0.1", got)
	}

	// Invalid RemoteAddr returns raw host string.
	rBadPeer := httptest.NewRequest("GET", "http://example.test/", nil)
	rBadPeer.RemoteAddr = "invalid-peer"
	rBadPeer.Header.Set("X-Forwarded-For", "203.0.113.15")
	if got := ClientIP(rBadPeer); got != "invalid-peer" {
		t.Fatalf("ClientIP bad peer = %q, want invalid-peer", got)
	}
}
