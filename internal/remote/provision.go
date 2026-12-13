package remote

import (
	"bytes"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"text/template"
	"time"

	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/builder"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/crypto"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/ssh"
	"github.com/ngohuynhngockhanh/frps-deploy-manager/internal/store"
)

//go:embed templates/*.tmpl
var tmplFS embed.FS

var tmpls = template.Must(template.ParseFS(tmplFS, "templates/*.tmpl"))

// ErrServerBusy is returned when an exclusive remote operation is already
// running against the same server.
var ErrServerBusy = errors.New("another operation is already running on this server")

// targetedServerStore matches the granular update methods provided by
// store.Store so provisioning never clobbers unrelated columns when available.
type targetedServerStore interface {
	UpdateServerHostKey(int64, string) error
	UpdateServerDashPassword(int64, string) error
	UpdateServerStatus(int64, string) error
	UpdateServerDeployResult(int64, string, string, int64) error
}

// LogFn receives progress updates during provisioning.
type LogFn func(phase string, ok bool, detail string)

// Deployer runs the provisioning pipeline against a server.
type Deployer struct {
	Store   *store.Store
	Builder *builder.Builder
	Sealer  *crypto.Sealer
	CFToken string // Cloudflare API token (empty if not configured)

	mu          sync.Mutex
	serverLocks map[int64]*sync.Mutex
}

func (d *Deployer) serverMutex(serverID int64) *sync.Mutex {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.serverLocks == nil {
		d.serverLocks = make(map[int64]*sync.Mutex)
	}
	m, ok := d.serverLocks[serverID]
	if !ok {
		m = &sync.Mutex{}
		d.serverLocks[serverID] = m
	}
	return m
}

// TryLockServer attempts to acquire the per-server operation lock without blocking.
func (d *Deployer) TryLockServer(serverID int64) (unlock func(), ok bool) {
	m := d.serverMutex(serverID)
	if !m.TryLock() {
		return nil, false
	}
	var once sync.Once
	return func() { once.Do(m.Unlock) }, true
}

// LockServer acquires the per-server operation lock, blocking until available.
func (d *Deployer) LockServer(serverID int64) (unlock func()) {
	m := d.serverMutex(serverID)
	m.Lock()
	var once sync.Once
	return func() { once.Do(m.Unlock) }
}

func (d *Deployer) updateHostKey(s store.Server, hostKey string) error {
	if d.Store == nil {
		return nil
	}
	if ts, ok := any(d.Store).(targetedServerStore); ok {
		return ts.UpdateServerHostKey(s.ID, hostKey)
	}
	s.HostKey = hostKey
	return d.Store.UpdateServer(s)
}

func (d *Deployer) updateDashPassword(s store.Server, pass string) error {
	if d.Store == nil {
		return nil
	}
	if ts, ok := any(d.Store).(targetedServerStore); ok {
		return ts.UpdateServerDashPassword(s.ID, pass)
	}
	s.DashPassword = pass
	return d.Store.UpdateServer(s)
}

func (d *Deployer) updateStatus(s store.Server, status string) error {
	if d.Store == nil {
		return nil
	}
	if ts, ok := any(d.Store).(targetedServerStore); ok {
		return ts.UpdateServerStatus(s.ID, status)
	}
	s.Status = status
	return d.Store.UpdateServer(s)
}

func (d *Deployer) updateDeployResult(s store.Server, status, frpsVersion string, deployedAt int64) error {
	if d.Store == nil {
		return nil
	}
	if ts, ok := any(d.Store).(targetedServerStore); ok {
		return ts.UpdateServerDeployResult(s.ID, status, frpsVersion, deployedAt)
	}
	s.Status = status
	s.FrpsVersion = frpsVersion
	s.LastDeployedAt = deployedAt
	return d.Store.UpdateServer(s)
}

// dialSSH connects to s and persists its host key on first TOFU sight.
func (d *Deployer) dialSSH(s store.Server) (*ssh.Client, store.Server, error) {
	client, err := ssh.Dial(SSHConfig(s))
	if err != nil {
		return nil, s, err
	}
	if client.PinnedOnDial && s.HostKey == "" && client.SeenHostKey != "" {
		if err := d.updateHostKey(s, client.SeenHostKey); err != nil {
			_ = client.Close()
			return nil, s, fmt.Errorf("persist host key: %w", err)
		}
		s.HostKey = client.SeenHostKey
	}
	return client, s, nil
}

// IsOurStackActive reports whether either frps-<project> or fp-multiuser-<project>
// is currently active on the remote host.
func IsOurStackActive(client *ssh.Client, project string) bool {
	if client == nil || project == "" {
		return false
	}
	frpsUnit := ssh.ShellQuote("frps-" + project)
	fpmuUnit := ssh.ShellQuote("fp-multiuser-" + project)
	out := client.Out(fmt.Sprintf(
		"{ systemctl is-active %s 2>/dev/null; systemctl is-active %s 2>/dev/null; }",
		frpsUnit, fpmuUnit,
	))
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) == "active" {
			return true
		}
	}
	return false
}

// Provision deploys/updates frps + fp-multiuser on the server. It is idempotent:
// re-running re-applies binaries, config and units and restarts the services.
// (nginx + certbot are handled separately in the cert milestone.)
func (d *Deployer) Provision(s store.Server, actor string, log LogFn) (store.Server, error) {
	unlock, ok := d.TryLockServer(s.ID)
	if !ok {
		return s, ErrServerBusy
	}
	defer unlock()

	step := func(phase string, ok bool, detail string) {
		if d.Store != nil {
			_ = d.Store.AddDeployEvent(s.ID, actor, phase, ok, detail)
		}
		if log != nil {
			log(phase, ok, detail)
		}
	}
	fail := func(phase string, err error) (store.Server, error) {
		step(phase, false, err.Error())
		s.Status = "error"
		_ = d.updateStatus(s, "error")
		return s, fmt.Errorf("%s: %w", phase, err)
	}

	// 1) Connect (+ TOFU pin).
	client, s, err := d.dialSSH(s)
	if err != nil {
		return fail("connect", err)
	}
	defer client.Close()
	step("connect", true, "host key "+client.Fingerprint())

	// 2) Facts + port-conflict guard (only on a first deploy).
	facts, err := client.Gather(InterestingPorts(s))
	if err != nil {
		return fail("facts", err)
	}
	if !facts.HasSystemd {
		return fail("facts", fmt.Errorf("systemd not available on remote"))
	}
	// Port-conflict guard: abort only when a port is held by something that is
	// NOT our own frps or fp-multiuser unit (i.e. a genuine conflict on a fresh host).
	oursActive := IsOurStackActive(client, s.Project)
	if !oursActive && len(facts.PortsInUse) > 0 {
		return fail("port-check", fmt.Errorf("ports already in use by another process: %v", portList(facts)))
	}
	step("facts", true, facts.Uname)

	// 3) Directories.
	base := s.RemotePath()
	for _, dir := range []string{base + "/bin", base + "/conf"} {
		if err := client.MkdirAll(dir); err != nil {
			return fail("mkdir", err)
		}
	}
	step("mkdir", true, base)

	// 4) Build (cached).
	frpsArt, err := d.Builder.BuildFrps(false)
	if err != nil {
		return fail("build-frps", err)
	}
	fpmuArt, err := d.Builder.BuildFpMultiuser(false)
	if err != nil {
		return fail("build-fpmultiuser", err)
	}
	step("build", true, fmt.Sprintf("frps %s, fp-multiuser %s", frpsArt.Version, fpmuArt.Version))

	// 5) Upload binaries (atomic).
	if err := client.UploadFile(frpsArt.Path, base+"/bin/frps", 0o755); err != nil {
		return fail("upload-frps", err)
	}
	if err := client.UploadFile(fpmuArt.Path, base+"/bin/fp-multiuser", 0o755); err != nil {
		return fail("upload-fpmultiuser", err)
	}
	step("upload", true, "binaries uploaded")

	// 6) tokens.txt from the DB (may be empty until users are added).
	tokens, err := d.renderTokens(s.ID)
	if err != nil {
		return fail("tokens", err)
	}
	if err := client.WriteFile(base+"/conf/tokens.txt", tokens, 0o600); err != nil {
		return fail("tokens", err)
	}
	step("tokens", true, fmt.Sprintf("%d user(s)", countLines(tokens)))

	// 7) frps.ini (generate a dashboard password if unset).
	if s.DashPassword == "" {
		s.DashPassword = randHex(9)
		if err := d.updateDashPassword(s, s.DashPassword); err != nil {
			return fail("frps.ini", fmt.Errorf("save dashboard password: %w", err))
		}
	}
	ini, err := render("frps.ini.tmpl", s)
	if err != nil {
		return fail("frps.ini", err)
	}
	if err := client.WriteFile(base+"/conf/frps.ini", ini, 0o600); err != nil {
		return fail("frps.ini", err)
	}
	step("frps.ini", true, fmt.Sprintf("dashboard on 127.0.0.1:%d", s.DashboardPort))

	// 8) systemd units.
	fpmuUnit, err := render("fp-multiuser.service.tmpl", s)
	if err != nil {
		return fail("units", err)
	}
	frpsUnit, err := render("frps.service.tmpl", s)
	if err != nil {
		return fail("units", err)
	}
	if err := client.WriteFile(fmt.Sprintf("/etc/systemd/system/fp-multiuser-%s.service", s.Project), fpmuUnit, 0o644); err != nil {
		return fail("units", err)
	}
	if err := client.WriteFile(fmt.Sprintf("/etc/systemd/system/frps-%s.service", s.Project), frpsUnit, 0o644); err != nil {
		return fail("units", err)
	}
	if _, err := client.MustRun("systemctl daemon-reload"); err != nil {
		return fail("daemon-reload", err)
	}
	step("units", true, "systemd units installed")

	// 9) Start fp-multiuser first, then frps.
	fpmuSvc := ssh.ShellQuote("fp-multiuser-" + s.Project)
	frpsSvc := ssh.ShellQuote("frps-" + s.Project)
	if _, err := client.MustRun(fmt.Sprintf("systemctl enable %s && systemctl restart %s", fpmuSvc, fpmuSvc)); err != nil {
		return fail("start-fpmultiuser", err)
	}
	if _, err := client.MustRun(fmt.Sprintf("systemctl enable %s && systemctl restart %s", frpsSvc, frpsSvc)); err != nil {
		return fail("start-frps", err)
	}
	step("start", true, "services started")

	// 10) Verify active + listening (retry ss up to 5x, 250ms apart).
	if out := client.Out("systemctl is-active " + fpmuSvc); out != "active" {
		return fail("verify", fmt.Errorf("fp-multiuser not active (%s): %s", out,
			client.Out(fmt.Sprintf("systemctl status --no-pager -l %s | tail -5", fpmuSvc))))
	}
	if out := client.Out("systemctl is-active " + frpsSvc); out != "active" {
		return fail("verify", fmt.Errorf("frps not active (%s): %s", out,
			client.Out(fmt.Sprintf("systemctl status --no-pager -l %s | tail -5", frpsSvc))))
	}
	listenCmd := fmt.Sprintf("PATH=/usr/sbin:/sbin:$PATH ss -ltnH | awk '{print $4}' | grep -E ':%d$' | head -1", s.BindPort)
	var listen string
	for i := 0; i < 5; i++ {
		listen = client.Out(listenCmd)
		if listen != "" {
			break
		}
		if i < 4 {
			time.Sleep(250 * time.Millisecond)
		}
	}
	if listen == "" {
		return fail("verify", fmt.Errorf("bindPort %d is NOT listening after service start", s.BindPort))
	}
	step("verify", true, fmt.Sprintf("both active; bindPort %d listening", s.BindPort))

	// 11) Mark ready.
	s.FrpsVersion = frpsArt.Version
	s.Status = "ready"
	s.LastDeployedAt = time.Now().Unix()
	if err := d.updateDeployResult(s, s.Status, s.FrpsVersion, s.LastDeployedAt); err != nil {
		return fail("finalize", err)
	}
	step("done", true, "deploy complete")
	return s, nil
}

// renderTokens builds the tokens.txt body ("user=token" lines) from the DB.
func (d *Deployer) renderTokens(serverID int64) ([]byte, error) {
	blobs, err := d.Store.FrpTokenBlobs(serverID)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(blobs))
	for n := range blobs {
		names = append(names, n)
	}
	sort.Strings(names)
	var buf bytes.Buffer
	for _, n := range names {
		tok, err := d.Sealer.Open(blobs[n])
		if err != nil {
			return nil, fmt.Errorf("decrypt token for %s: %w", n, err)
		}
		if strings.ContainsAny(n, "\r\n=") || bytes.ContainsAny(tok, "\r\n") {
			return nil, fmt.Errorf("invalid control character in frp credentials for %s", n)
		}
		fmt.Fprintf(&buf, "%s=%s\n", n, tok)
	}
	return buf.Bytes(), nil
}

func validateServerTemplateFields(s store.Server) error {
	for _, f := range []struct {
		name string
		val  string
	}{
		{"DashUser", s.DashUser},
		{"DashPassword", s.DashPassword},
		{"Project", s.Project},
		{"Domain", s.Domain},
		{"Domain2", s.Domain2},
		{"RemoteBase", s.RemoteBase},
	} {
		if strings.ContainsAny(f.val, "\r\n\x00") {
			return fmt.Errorf("invalid control character in %s", f.name)
		}
	}
	return nil
}

func render(name string, data any) ([]byte, error) {
	if s, ok := data.(store.Server); ok {
		if err := validateServerTemplateFields(s); err != nil {
			return nil, err
		}
	} else if sp, ok := data.(*store.Server); ok && sp != nil {
		if err := validateServerTemplateFields(*sp); err != nil {
			return nil, err
		}
	}
	var buf bytes.Buffer
	if err := tmpls.ExecuteTemplate(&buf, name, data); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func portList(f ssh.Facts) []int {
	var ps []int
	for p := range f.PortsInUse {
		ps = append(ps, p)
	}
	sort.Ints(ps)
	return ps
}

func countLines(b []byte) int {
	if len(b) == 0 {
		return 0
	}
	return bytes.Count(b, []byte("\n"))
}
