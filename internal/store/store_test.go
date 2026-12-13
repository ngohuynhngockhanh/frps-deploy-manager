package store

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	appcrypto "github.com/ngohuynhngockhanh/frps-deploy-manager/internal/crypto"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func sampleServer() Server {
	return Server{
		Name: "inut-jsc", Host: "77.88.206.18", SSHPort: 6464, SSHUser: "root",
		AuthKind: "agent", Project: "frps", RemoteBase: "/root/inut-jsc",
		Domain: "io.vnmap3d.com", BindPort: 9000, DashboardPort: 9001,
		VhostHTTPPort: 9002, FpmuPort: 9003, DashUser: "admin", CertEmail: "kspprovn@gmail.com",
	}
}

func TestServerCRUD(t *testing.T) {
	st := testStore(t)

	s, err := st.CreateServer(sampleServer())
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if s.ID == 0 || s.CreatedAt == 0 {
		t.Fatalf("expected id/created_at set, got %+v", s)
	}
	if s.RemotePath() != "/root/inut-jsc/frps" {
		t.Fatalf("RemotePath = %q", s.RemotePath())
	}

	got, err := st.GetServer(s.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.Host != "77.88.206.18" || got.FpmuPort != 9003 || got.Status != "unprovisioned" {
		t.Fatalf("unexpected server: %+v", got)
	}

	got.Status = "ready"
	got.FrpsVersion = "0.54.0"
	if err := st.UpdateServer(got); err != nil {
		t.Fatalf("update: %v", err)
	}
	got2, _ := st.GetServer(s.ID)
	if got2.Status != "ready" || got2.FrpsVersion != "0.54.0" {
		t.Fatalf("update not persisted: %+v", got2)
	}

	list, err := st.ListServers()
	if err != nil || len(list) != 1 {
		t.Fatalf("list: %v len=%d", err, len(list))
	}

	if err := st.DeleteServer(s.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := st.GetServer(s.ID); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
}

func TestUniqueHostProject(t *testing.T) {
	st := testStore(t)
	if _, err := st.CreateServer(sampleServer()); err != nil {
		t.Fatalf("first create: %v", err)
	}
	if _, err := st.CreateServer(sampleServer()); err == nil {
		t.Fatal("expected UNIQUE(host, project) violation on duplicate")
	}
}

func TestMigrationsIdempotent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "m.db")
	st1, err := Open(path)
	if err != nil {
		t.Fatalf("open1: %v", err)
	}
	st1.Close()
	// Re-opening applies no new migrations and must not error.
	st2, err := Open(path)
	if err != nil {
		t.Fatalf("open2: %v", err)
	}
	st2.Close()
}

func TestSingleAdminAndFrpUserOwnership(t *testing.T) {
	st := testStore(t)
	admin, err := st.CreateAppUser("root", "hash", RoleAdmin, false)
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}
	if _, err := st.CreateAppUser("second-root", "hash", RoleAdmin, false); err == nil {
		t.Fatal("expected the single-admin index to reject a second admin")
	}
	manager, err := st.CreateAppUser("site-manager", "hash", RoleManager, false)
	if err != nil {
		t.Fatalf("create manager: %v", err)
	}
	s, err := st.CreateServer(sampleServer())
	if err != nil {
		t.Fatalf("create server: %v", err)
	}
	u, err := st.AddFrpUser(s.ID, "camera", []byte("sealed"), manager.ID)
	if err != nil {
		t.Fatalf("add frp user: %v", err)
	}
	got, err := st.GetFrpUser(u.ID)
	if err != nil || got.CreatedByID != manager.ID || got.CreatorName != manager.Username {
		t.Fatalf("unexpected owner: %+v err=%v", got, err)
	}
	if err := st.DeleteAppUser(manager.ID); err != nil {
		t.Fatalf("delete manager: %v", err)
	}
	got, err = st.GetFrpUser(u.ID)
	if err != nil || got.CreatedByID != 0 || got.CreatorName != "" {
		t.Fatalf("deleted manager should leave an admin-owned FRP user: %+v err=%v", got, err)
	}
	if admin.ID == 0 {
		t.Fatal("expected root admin id")
	}
}

func TestServerNATDefaults(t *testing.T) {
	st := testStore(t)
	s, err := st.CreateServer(sampleServer())
	if err != nil {
		t.Fatalf("create server: %v", err)
	}
	got, err := st.GetServer(s.ID)
	if err != nil {
		t.Fatalf("get server: %v", err)
	}
	if got.NatPortStart != 10000 || got.NatPortEnd != 60000 || got.MaxPortsPerClient != 50 {
		t.Fatalf("unexpected NAT defaults: %+v", got)
	}
}

func TestDBFilePermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "perm.db")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatalf("precreate: %v", err)
	}
	st, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		info, err := os.Stat(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatalf("stat %s: %v", p, err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("%s mode = %o, want 0600", p, perm)
		}
	}
}

type failingSealer struct{}

func (failingSealer) Seal([]byte) ([]byte, error)   { return nil, errors.New("seal boom") }
func (failingSealer) Open([]byte) ([]byte, error)   { return nil, errors.New("open boom") }

func TestSealingAADAndLegacyCompatibility(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "sealed.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	sealer, err := appcrypto.LoadOrCreateSealer(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("sealer: %v", err)
	}
	st.SetSealer(sealer)

	mgr, err := st.CreateAppUser("mgr", "hash", RoleManager, false)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	s := sampleServer()
	s.DashPassword = "dash-secret"
	s.CFToken = "cf-1"
	s.CFToken2 = "cf-2"
	created, err := st.CreateServer(s)
	if err != nil {
		t.Fatalf("create server: %v", err)
	}
	if err := st.SetUserServers(mgr.ID, []int64{created.ID}); err != nil {
		t.Fatalf("assign server: %v", err)
	}

	var rawDash, rawCF1, rawCF2 string
	if err := st.DB().QueryRow(`SELECT dash_password, cf_token, cf_token2 FROM servers WHERE id = ?`, created.ID).
		Scan(&rawDash, &rawCF1, &rawCF2); err != nil {
		t.Fatalf("query raw: %v", err)
	}
	for name, val := range map[string]string{"dash": rawDash, "cf1": rawCF1, "cf2": rawCF2} {
		if !strings.HasPrefix(val, "enc2:") {
			t.Fatalf("%s raw value = %q, want enc2: prefix", name, val)
		}
	}

	got, err := st.GetServer(created.ID)
	if err != nil {
		t.Fatalf("GetServer: %v", err)
	}
	if got.DashPassword != "dash-secret" || got.CFToken != "cf-1" || got.CFToken2 != "cf-2" {
		t.Fatalf("decrypted mismatch: %+v", got)
	}
	if list, err := st.ListServers(); err != nil || len(list) != 1 || list[0].CFToken != "cf-1" {
		t.Fatalf("ListServers: len=%d err=%v", len(list), err)
	}
	if list, err := st.ListServersForUser(mgr.ID); err != nil || len(list) != 1 || list[0].CFToken2 != "cf-2" {
		t.Fatalf("ListServersForUser: len=%d err=%v", len(list), err)
	}

	// Legacy "enc:" (nil AAD) must still decrypt cleanly.
	legacyBlob, err := sealer.Seal([]byte("legacy-dash-pw"))
	if err != nil {
		t.Fatalf("legacy seal: %v", err)
	}
	legacyEnc := "enc:" + base64.StdEncoding.EncodeToString(legacyBlob)
	if _, err := st.DB().Exec(`UPDATE servers SET dash_password = ? WHERE id = ?`, legacyEnc, created.ID); err != nil {
		t.Fatalf("update legacy: %v", err)
	}
	gotLegacy, err := st.GetServer(created.ID)
	if err != nil || gotLegacy.DashPassword != "legacy-dash-pw" {
		t.Fatalf("legacy enc: decrypt failed: got=%q err=%v", gotLegacy.DashPassword, err)
	}

	// Column swap (wrong AAD) must fail closed.
	if _, err := st.DB().Exec(`UPDATE servers SET cf_token2 = ? WHERE id = ?`, rawCF1, created.ID); err != nil {
		t.Fatalf("swap aad: %v", err)
	}
	if _, err := st.GetServer(created.ID); err == nil {
		t.Fatal("expected AAD mismatch to fail closed")
	}
	if _, err := st.ListServers(); err == nil {
		t.Fatal("expected ListServers to fail closed on AAD mismatch")
	}
	if _, err := st.ListServersForUser(mgr.ID); err == nil {
		t.Fatal("expected ListServersForUser to fail closed on AAD mismatch")
	}

	// Corrupted legacy "enc:" must fail closed.
	if _, err := st.DB().Exec(`UPDATE servers SET cf_token2 = ?, dash_password = 'enc:!!!bad' WHERE id = ?`, rawCF2, created.ID); err != nil {
		t.Fatalf("corrupt enc: %v", err)
	}
	if _, err := st.GetServer(created.ID); err == nil {
		t.Fatal("expected corrupted enc: to fail closed")
	}

	// Missing sealer must fail closed for prefixed secrets.
	stNoSealer, err := Open(dbPath)
	if err != nil {
		t.Fatalf("reopen without sealer: %v", err)
	}
	defer stNoSealer.Close()
	if _, err := stNoSealer.GetServer(created.ID); err == nil {
		t.Fatal("expected missing sealer to fail closed on enc:/enc2:")
	}

	// Failing sealer on write must fail closed (never write plaintext).
	st.SetSealer(failingSealer{})
	if err := st.UpdateServerDashPassword(created.ID, "never-plaintext"); err == nil {
		t.Fatal("expected failing sealer to abort UpdateServerDashPassword")
	}
	if _, err := st.CreateServer(s); err == nil {
		t.Fatal("expected failing sealer to abort CreateServer")
	}
}

func TestTargetedServerUpdates(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "u.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()
	sealer, _ := appcrypto.LoadOrCreateSealer(filepath.Join(dir, "k"))
	st.SetSealer(sealer)

	s := sampleServer()
	s.DashPassword = "initial-pw"
	created, err := st.CreateServer(s)
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	if err := st.UpdateServerHostKey(created.ID, "ssh-ed25519 AAAA"); err != nil {
		t.Fatalf("UpdateServerHostKey: %v", err)
	}
	if err := st.UpdateServerDashPassword(created.ID, "rotated-pw"); err != nil {
		t.Fatalf("UpdateServerDashPassword: %v", err)
	}
	if err := st.UpdateServerStatus(created.ID, "provisioning"); err != nil {
		t.Fatalf("UpdateServerStatus: %v", err)
	}
	if err := st.UpdateServerDeployResult(created.ID, "ready", "0.61.0", 1700000000); err != nil {
		t.Fatalf("UpdateServerDeployResult: %v", err)
	}

	got, err := st.GetServer(created.ID)
	if err != nil {
		t.Fatalf("GetServer: %v", err)
	}
	if got.HostKey != "ssh-ed25519 AAAA" || got.DashPassword != "rotated-pw" ||
		got.Status != "ready" || got.FrpsVersion != "0.61.0" || got.LastDeployedAt != 1700000000 ||
		got.Name != s.Name {
		t.Fatalf("unexpected server after targeted updates: %+v", got)
	}
	if err := st.UpdateServerStatus(99999, "ready"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestCountFrpUsersByServerAndPruneDeployEvents(t *testing.T) {
	st := testStore(t)
	s1, _ := st.CreateServer(sampleServer())
	s2Def := sampleServer()
	s2Def.Name = "s2"
	s2Def.Host = "10.0.0.2"
	s2, _ := st.CreateServer(s2Def)

	_, _ = st.AddFrpUser(s1.ID, "u1", []byte("a"), 0)
	_, _ = st.AddFrpUser(s1.ID, "u2", []byte("b"), 0)
	_, _ = st.AddFrpUser(s2.ID, "u3", []byte("c"), 0)

	counts, err := st.CountFrpUsersByServer()
	if err != nil {
		t.Fatalf("CountFrpUsersByServer: %v", err)
	}
	if counts[s1.ID] != 2 || counts[s2.ID] != 1 {
		t.Fatalf("counts = %v, want s1=2 s2=1", counts)
	}

	for i := 0; i < 5; i++ {
		_ = st.AddDeployEvent(s1.ID, "admin", "step", true, "detail")
	}
	for i := 0; i < 3; i++ {
		_ = st.AddDeployEvent(s2.ID, "admin", "step", true, "detail")
	}
	if err := st.PruneDeployEvents(2); err != nil {
		t.Fatalf("PruneDeployEvents: %v", err)
	}
	ev1, _ := st.RecentDeployEvents(s1.ID, 10)
	ev2, _ := st.RecentDeployEvents(s2.ID, 10)
	if len(ev1) != 2 || len(ev2) != 2 {
		t.Fatalf("expected 2 events per server, got s1=%d s2=%d", len(ev1), len(ev2))
	}
}

func TestSessionsHashedAndLegacyMigration(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "sess.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()
	sealer, _ := appcrypto.LoadOrCreateSealer(filepath.Join(dir, "k"))
	st.SetSealer(sealer)

	rawTok := "raw-token-abc"
	if err := st.SaveSession(Session{Token: rawTok, Username: "admin", CSRF: "csrf-xyz", ExpiresAt: 9999999999}); err != nil {
		t.Fatalf("SaveSession: %v", err)
	}

	sum := sha256.Sum256([]byte(rawTok))
	wantHash := "sha256:" + hex.EncodeToString(sum[:])

	var dbTok, dbCSRF string
	if err := st.DB().QueryRow(`SELECT token, csrf FROM sessions WHERE username = 'admin'`).Scan(&dbTok, &dbCSRF); err != nil {
		t.Fatalf("query session: %v", err)
	}
	if dbTok != wantHash {
		t.Fatalf("stored token = %q, want %q", dbTok, wantHash)
	}
	if !strings.HasPrefix(dbCSRF, "enc2:") {
		t.Fatalf("stored csrf = %q, want enc2: prefix", dbCSRF)
	}

	got, err := st.GetSession(rawTok)
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	if got.Token != rawTok || got.CSRF != "csrf-xyz" || got.Username != "admin" {
		t.Fatalf("GetSession = %+v", got)
	}

	// Legacy raw token + plaintext CSRF row should load and migrate in-place.
	legacyTok := "legacy-raw-token"
	if _, err := st.DB().Exec(`INSERT INTO sessions(token, username, csrf, expires_at) VALUES(?,?,?,?)`,
		legacyTok, "legacy-user", "legacy-csrf", 9999999999); err != nil {
		t.Fatalf("insert legacy: %v", err)
	}
	gotLegacy, err := st.GetSession(legacyTok)
	if err != nil {
		t.Fatalf("GetSession(legacy): %v", err)
	}
	if gotLegacy.CSRF != "legacy-csrf" || gotLegacy.Token != legacyTok {
		t.Fatalf("legacy session mismatch: %+v", gotLegacy)
	}
	var migTok, migCSRF string
	if err := st.DB().QueryRow(`SELECT token, csrf FROM sessions WHERE username = 'legacy-user'`).Scan(&migTok, &migCSRF); err != nil {
		t.Fatalf("query migrated: %v", err)
	}
	lSum := sha256.Sum256([]byte(legacyTok))
	if migTok != "sha256:"+hex.EncodeToString(lSum[:]) || !strings.HasPrefix(migCSRF, "enc2:") {
		t.Fatalf("legacy row not migrated: token=%q csrf=%q", migTok, migCSRF)
	}
	// Subsequent lookup hits the migrated hashed row.
	if _, err := st.GetSession(legacyTok); err != nil {
		t.Fatalf("second GetSession(legacy): %v", err)
	}

	// DeleteSession deletes both hashed and raw forms.
	if err := st.DeleteSession(rawTok); err != nil {
		t.Fatalf("DeleteSession: %v", err)
	}
	if _, err := st.GetSession(rawTok); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
	rawOnly := "unmigrated-raw"
	_, _ = st.DB().Exec(`INSERT INTO sessions(token, username, csrf, expires_at) VALUES(?,?,?,?)`, rawOnly, "u", "c", 9999999999)
	if err := st.DeleteSession(rawOnly); err != nil {
		t.Fatalf("DeleteSession(rawOnly): %v", err)
	}
	if _, err := st.GetSession(rawOnly); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after deleting raw row, got %v", err)
	}
}
