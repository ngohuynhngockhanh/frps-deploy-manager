package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

var errBlockedSSRFAddress = errors.New("upstream target resolves to a blocked internal/non-public address")

// isBlockedIP reports whether ip is nil, invalid, loopback, private (RFC1918 /
// ULA), link-local, multicast, unspecified, or CGNAT (100.64.0.0/10).
func isBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	if !addr.IsValid() {
		return true
	}
	if addr.IsLoopback() || addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() || addr.IsMulticast() ||
		addr.IsUnspecified() {
		return true
	}
	// Block RFC6598 shared/CGNAT space (100.64.0.0/10) as well.
	if cgnatPrefix.Contains(addr) {
		return true
	}
	return false
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// newSSRFSafeTransport builds an http.Transport whose DialContext resolves the
// destination host, rejects any loopback/private/link-local/multicast/unspecified
// IP, and pins the dial to the validated IP (preventing DNS rebinding).
func newSSRFSafeTransport() *http.Transport {
	dialer := &net.Dialer{
		Timeout:   6 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(_ string, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return errBlockedSSRFAddress
			}
			ip := net.ParseIP(host)
			if isBlockedIP(ip) {
				return errBlockedSSRFAddress
			}
			return nil
		},
	}

	return &http.Transport{
		Proxy:               nil, // never route internal upstream probes through env proxies
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        32,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 6 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("invalid upstream address %q: %w", addr, err)
			}
			if ip := net.ParseIP(host); ip != nil {
				if isBlockedIP(ip) {
					return nil, fmt.Errorf("%w: %s", errBlockedSSRFAddress, host)
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			}

			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("%w: no addresses for %s", errBlockedSSRFAddress, host)
			}
			for _, resolved := range ips {
				if isBlockedIP(resolved.IP) {
					return nil, fmt.Errorf("%w: %s (%s)", errBlockedSSRFAddress, host, resolved.IP)
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
		},
	}
}

var defaultUpstreamTransport http.RoundTripper = newSSRFSafeTransport()

func (d Deps) upstreamTransport() http.RoundTripper {
	if d.UpstreamTransport != nil {
		return d.UpstreamTransport
	}
	return defaultUpstreamTransport
}

func (d Deps) upstreamHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: d.upstreamTransport(),
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
