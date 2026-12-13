package remote

import (
	"strings"
	"testing"

	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/store"
)

func TestFrpsTemplateIncludesNATSafety(t *testing.T) {
	b, err := render("frps.ini.tmpl", store.Server{
		BindPort: 9000, DashboardPort: 9001, VhostHTTPPort: 9002, FpmuPort: 9003,
		NatPortStart: 10000, NatPortEnd: 60000, MaxPortsPerClient: 50,
	})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	config := string(b)
	for _, want := range []string{"allow_ports = 10000-60000", "max_ports_per_client = 50"} {
		if !strings.Contains(config, want) {
			t.Fatalf("config missing %q:\n%s", want, config)
		}
	}
}

func TestNginxTemplatesHardened(t *testing.T) {
	s := store.Server{
		Domain:        "frp.example.com",
		DashboardPort: 9001,
		VhostHTTPPort: 9002,
	}

	plainBytes, err := render("nginx.conf.tmpl", s)
	if err != nil {
		t.Fatalf("render nginx.conf.tmpl: %v", err)
	}
	plain := string(plainBytes)
	for _, want := range []string{
		"proxy_http_version 1.1;",
		"proxy_set_header Upgrade $http_upgrade;",
		"proxy_set_header Connection $connection_upgrade;",
		"client_max_body_size 100m;",
		"proxy_read_timeout 300s;",
	} {
		if !strings.Contains(plain, want) {
			t.Errorf("nginx.conf.tmpl missing %q:\n%s", want, plain)
		}
	}

	wcBytes, err := render("nginx-wildcard.conf.tmpl", s)
	if err != nil {
		t.Fatalf("render nginx-wildcard.conf.tmpl: %v", err)
	}
	wc := string(wcBytes)
	for _, want := range []string{
		"proxy_http_version 1.1;",
		`proxy_set_header Connection "";`,
		"client_max_body_size 100m;",
		"proxy_read_timeout 300s;",
		"proxy_set_header Connection $connection_upgrade;",
	} {
		if !strings.Contains(wc, want) {
			t.Errorf("nginx-wildcard.conf.tmpl missing %q:\n%s", want, wc)
		}
	}
}

func TestRenderRejectsControlCharacters(t *testing.T) {
	cases := []struct {
		name string
		srv  store.Server
	}{
		{"DashUser newline", store.Server{DashUser: "admin\nevil=1"}},
		{"DashPassword cr", store.Server{DashPassword: "pass\revil"}},
		{"Project newline", store.Server{Project: "proj\nrm -rf"}},
		{"Domain newline", store.Server{Domain: "a.com\nserver {}"}},
		{"Domain2 cr", store.Server{Domain2: "b.com\r"}},
	}
	for _, tc := range cases {
		if _, err := render("frps.ini.tmpl", tc.srv); err == nil {
			t.Errorf("%s: expected control char error, got nil", tc.name)
		}
	}
}
