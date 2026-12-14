package store

import (
	"bytes"
	"encoding/base64"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	appcrypto "github.com/ngohuynhngockhanh/frps-deploy-manager/internal/crypto"
)

func TestAppUsersCRUD(t *testing.T) {
	st := testStore(t)

	n, err := st.CountAppUsers()
	if err != nil || n != 0 {
		t.Fatalf("CountAppUsers initial = %d err=%v, want 0", n, err)
	}

	admin, err := st.CreateAppUser("admin", "hash1", RoleAdmin, true)
	if err != nil {
		t.Fatalf("CreateAppUser admin: %v", err)
	}
	if admin.ID == 0 || admin.Role != RoleAdmin || !admin.MustChangePassword {
		t.Fatalf("unexpected admin: %+v", admin)
	}

	// Empty role defaults to RoleManager.
	mgr1, err := st.CreateAppUser("zoe", "hash2", "", false)
	if err != nil {
		t.Fatalf("CreateAppUser zoe: %v", err)
	}
	if mgr1.Role != RoleManager || mgr1.MustChangePassword {
		t.Fatalf("unexpected mgr1: %+v", mgr1)
	}
	mgr2, err := st.CreateAppUser("amy", "hash3", RoleManager, true)
	if err != nil {
		t.Fatalf("CreateAppUser amy: %v", err)
	}

	// Duplicate username fails.
	if _, err := st.CreateAppUser("amy", "hash4", RoleManager, false); err == nil {
		t.Fatal("expected duplicate username error")
	}

	n, err = st.CountAppUsers()
	if err != nil || n != 3 {
		t.Fatalf("CountAppUsers = %d err=%v, want 3", n, err)
	}

	gotByID, err := st.GetAppUser(mgr1.ID)
	if err != nil || gotByID.Username != "zoe" {
		t.Fatalf("GetAppUser: %+v err=%v", gotByID, err)
	}
	if _, err := st.GetAppUser(99999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetAppUser missing: %v", err)
	}

	gotByName, err := st.GetAppUserByUsername("amy")
	if err != nil || gotByName.ID != mgr2.ID || !gotByName.MustChangePassword {
		t.Fatalf("GetAppUserByUsername: %+v err=%v", gotByName, err)
	}
	if _, err := st.GetAppUserByUsername("nobody"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetAppUserByUsername missing: %v", err)
	}

	list, err := st.ListAppUsers()
	if err != nil || len(list) != 3 {
		t.Fatalf("ListAppUsers: len=%d err=%v", len(list), err)
	}
	// Ordered by role (admin before manager), then username (amy before zoe).
	if list[0].Username != "admin" || list[1].Username != "amy" || list[2].Username != "zoe" {
		t.Fatalf("unexpected ListAppUsers order: %+v", list)
	}

	// SetAppUserPassword updates PwHash and clears MustChangePassword.
	if err := st.SetAppUserPassword(mgr2.ID, "new-hash"); err != nil {
		t.Fatalf("SetAppUserPassword: %v", err)
	}
	updated, err := st.GetAppUser(mgr2.ID)
	if err != nil || updated.PwHash != "new-hash" || updated.MustChangePassword {
		t.Fatalf("after SetAppUserPassword: %+v err=%v", updated, err)
	}

	if err := st.DeleteAppUser(mgr1.ID); err != nil {
		t.Fatalf("DeleteAppUser: %v", err)
	}
	if err := st.DeleteAppUser(mgr1.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteAppUser missing: %v", err)
	}
}

func TestFrpUsersCRUDAndTokens(t *testing.T) {
	st := testStore(t)
	srv, err := st.CreateServer(sampleServer())
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	mgr, err := st.CreateAppUser("mgr1", "h", RoleManager, false)
	if err != nil {
		t.Fatalf("CreateAppUser: %v", err)
	}

	u1, err := st.AddFrpUser(srv.ID, "cam-b", []byte("blob-b"), mgr.ID)
	if err != nil {
		t.Fatalf("AddFrpUser cam-b: %v", err)
	}
	u2, err := st.AddFrpUser(srv.ID, "cam-a", []byte("blob-a"), 0)
	if err != nil {
		t.Fatalf("AddFrpUser cam-a: %v", err)
	}
	// Duplicate username on same server fails.
	if _, err := st.AddFrpUser(srv.ID, "cam-a", []byte("dup"), 0); err == nil {
		t.Fatal("expected duplicate frp user error")
	}

	users, err := st.ListFrpUsers(srv.ID)
	if err != nil || len(users) != 2 {
		t.Fatalf("ListFrpUsers: len=%d err=%v", len(users), err)
	}
	// Ordered by username: cam-a, cam-b.
	if users[0].Username != "cam-a" || users[0].CreatedByID != 0 || users[0].CreatorName != "" {
		t.Fatalf("unexpected users[0]: %+v", users[0])
	}
	if users[1].Username != "cam-b" || users[1].CreatedByID != mgr.ID || users[1].CreatorName != "mgr1" || !users[1].Enabled {
		t.Fatalf("unexpected users[1]: %+v", users[1])
	}

	if _, err := st.GetFrpUser(99999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetFrpUser missing: %v", err)
	}

	// Disable cam-a directly to verify FrpTokenBlobs skips disabled users.
	if _, err := st.DB().Exec(`UPDATE frp_users SET enabled = 0 WHERE id = ?`, u2.ID); err != nil {
		t.Fatalf("disable cam-a: %v", err)
	}
	blobs, err := st.FrpTokenBlobs(srv.ID)
	if err != nil || len(blobs) != 1 || !bytes.Equal(blobs["cam-b"], []byte("blob-b")) {
		t.Fatalf("FrpTokenBlobs = %v err=%v", blobs, err)
	}

	if err := st.UpdateFrpToken(u1.ID, []byte("blob-b-rotated")); err != nil {
		t.Fatalf("UpdateFrpToken: %v", err)
	}
	if err := st.UpdateFrpToken(99999, []byte("x")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("UpdateFrpToken missing: %v", err)
	}
	blobs, err = st.FrpTokenBlobs(srv.ID)
	if err != nil || !bytes.Equal(blobs["cam-b"], []byte("blob-b-rotated")) {
		t.Fatalf("FrpTokenBlobs after rotate = %v err=%v", blobs, err)
	}

	counts, err := st.CountFrpUsersByServer()
	if err != nil || counts[srv.ID] != 2 {
		t.Fatalf("CountFrpUsersByServer = %v err=%v", counts, err)
	}

	if err := st.DeleteFrpUser(u2.ID); err != nil {
		t.Fatalf("DeleteFrpUser: %v", err)
	}
	if err := st.DeleteFrpUser(u2.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteFrpUser missing: %v", err)
	}
}

func TestUserServersAssignment(t *testing.T) {
	st := testStore(t)
	mgr, err := st.CreateAppUser("mgr", "h", RoleManager, false)
	if err != nil {
		t.Fatalf("CreateAppUser: %v", err)
	}
	other, err := st.CreateAppUser("other", "h", RoleManager, false)
	if err != nil {
		t.Fatalf("CreateAppUser other: %v", err)
	}

	s1Def := sampleServer()
	s1Def.Name = "beta"
	s1Def.Host = "10.0.0.1"
	s1, err := st.CreateServer(s1Def)
	if err != nil {
		t.Fatalf("CreateServer s1: %v", err)
	}
	s2Def := sampleServer()
	s2Def.Name = "alpha"
	s2Def.Host = "10.0.0.2"
	s2, err := st.CreateServer(s2Def)
	if err != nil {
		t.Fatalf("CreateServer s2: %v", err)
	}

	// Assign s1 and s2 (with duplicate to test INSERT OR IGNORE).
	if err := st.SetUserServers(mgr.ID, []int64{s1.ID, s2.ID, s1.ID}); err != nil {
		t.Fatalf("SetUserServers: %v", err)
	}
	ids, err := st.UserServerIDs(mgr.ID)
	if err != nil || len(ids) != 2 || !ids[s1.ID] || !ids[s2.ID] {
		t.Fatalf("UserServerIDs = %v err=%v", ids, err)
	}
	if ok, err := st.UserCanAccess(mgr.ID, s1.ID); err != nil || !ok {
		t.Fatalf("UserCanAccess s1 = %v err=%v", ok, err)
	}
	if ok, err := st.UserCanAccess(other.ID, s1.ID); err != nil || ok {
		t.Fatalf("UserCanAccess other = %v err=%v", ok, err)
	}

	// ListServersForUser returns ordered by name (alpha then beta).
	list, err := st.ListServersForUser(mgr.ID)
	if err != nil || len(list) != 2 || list[0].ID != s2.ID || list[1].ID != s1.ID {
		t.Fatalf("ListServersForUser = %+v err=%v", list, err)
	}

	// Replace with only s2.
	if err := st.SetUserServers(mgr.ID, []int64{s2.ID}); err != nil {
		t.Fatalf("SetUserServers replace: %v", err)
	}
	if ok, _ := st.UserCanAccess(mgr.ID, s1.ID); ok {
		t.Fatal("expected s1 access revoked")
	}
	if ok, _ := st.UserCanAccess(mgr.ID, s2.ID); !ok {
		t.Fatal("expected s2 access kept")
	}
}

func TestDeployEventsAndPruneErrors(t *testing.T) {
	st := testStore(t)
	srv, _ := st.CreateServer(sampleServer())

	if err := st.AddDeployEvent(srv.ID, "admin", "build", true, "compiled ok"); err != nil {
		t.Fatalf("AddDeployEvent 1: %v", err)
	}
	if err := st.AddDeployEvent(srv.ID, "admin", "verify", false, "port closed"); err != nil {
		t.Fatalf("AddDeployEvent 2: %v", err)
	}

	evs, err := st.RecentDeployEvents(srv.ID, 10)
	if err != nil || len(evs) != 2 {
		t.Fatalf("RecentDeployEvents: len=%d err=%v", len(evs), err)
	}
	// Newest first.
	if evs[0].Phase != "verify" || evs[0].OK || evs[1].Phase != "build" || !evs[1].OK {
		t.Fatalf("unexpected events: %+v", evs)
	}

	if err := st.PruneDeployEvents(-1); err == nil {
		t.Fatal("expected error for negative keepPerServer")
	}
}

func TestSessionsDeleteForUsernameAndExpired(t *testing.T) {
	st := testStore(t)

	aliceKey1, aliceKey2 := "k-alice-1", "k-alice-2"
	bobExpiredKey, bobActiveKey := "k-bob-expired", "k-bob-active"

	if err := st.SaveSession(Session{Token: aliceKey1, Username: "alice", CSRF: "c1", ExpiresAt: 2000}); err != nil {
		t.Fatalf("SaveSession 1: %v", err)
	}
	// Upsert expiry on conflict.
	if err := st.SaveSession(Session{Token: aliceKey1, Username: "alice", CSRF: "c1", ExpiresAt: 3000}); err != nil {
		t.Fatalf("SaveSession conflict update: %v", err)
	}
	if got, err := st.GetSession(aliceKey1); err != nil || got.ExpiresAt != 3000 {
		t.Fatalf("GetSession after upsert: %+v err=%v", got, err)
	}

	_ = st.SaveSession(Session{Token: aliceKey2, Username: "alice", CSRF: "c2", ExpiresAt: 3000})
	_ = st.SaveSession(Session{Token: bobExpiredKey, Username: "bob", CSRF: "c3", ExpiresAt: 1000})
	_ = st.SaveSession(Session{Token: bobActiveKey, Username: "bob", CSRF: "c4", ExpiresAt: 5000})

	if err := st.DeleteSessionsForUsername("alice"); err != nil {
		t.Fatalf("DeleteSessionsForUsername: %v", err)
	}
	if _, err := st.GetSession(aliceKey1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected %s deleted, got %v", aliceKey1, err)
	}
	if _, err := st.GetSession(aliceKey2); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected %s deleted, got %v", aliceKey2, err)
	}

	if err := st.DeleteExpiredSessions(2000); err != nil {
		t.Fatalf("DeleteExpiredSessions: %v", err)
	}
	if _, err := st.GetSession(bobExpiredKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected expired bob session deleted, got %v", err)
	}
	if _, err := st.GetSession(bobActiveKey); err != nil {
		t.Fatalf("expected active bob session retained, got %v", err)
	}
}

type legacyOnlySealer struct{}

func (legacyOnlySealer) Seal(p []byte) ([]byte, error) { return append([]byte("L:"), p...), nil }
func (legacyOnlySealer) Open(b []byte) ([]byte, error) {
	if !bytes.HasPrefix(b, []byte("L:")) {
		return nil, errors.New("bad legacy blob")
	}
	return bytes.TrimPrefix(b, []byte("L:")), nil
}

func TestTamperedCiphertextAndNonAADSealerFailClosed(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "tamper.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	sealer, err := appcrypto.LoadOrCreateSealer(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("sealer: %v", err)
	}
	st.SetSealer(sealer)

	s := sampleServer()
	s.DashPassword = "secret"
	s.TCPMux = true
	created, err := st.CreateServer(s)
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	var rawDash string
	if err := st.DB().QueryRow(`SELECT dash_password FROM servers WHERE id = ?`, created.ID).Scan(&rawDash); err != nil {
		t.Fatalf("query dash_password: %v", err)
	}
	blob, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(rawDash, "enc2:"))
	if err != nil {
		t.Fatalf("decode enc2: %v", err)
	}
	blob[len(blob)-1] ^= 0xff
	tampered := "enc2:" + base64.StdEncoding.EncodeToString(blob)
	if _, err := st.DB().Exec(`UPDATE servers SET dash_password = ? WHERE id = ?`, tampered, created.ID); err != nil {
		t.Fatalf("write tampered: %v", err)
	}
	if _, err := st.GetServer(created.ID); err == nil {
		t.Fatal("expected GetServer to fail closed on tampered enc2: ciphertext")
	}
	if _, err := st.ListServers(); err == nil {
		t.Fatal("expected ListServers to fail closed on tampered enc2: ciphertext")
	}

	// Non-AAD sealer cannot open enc2:, but can seal/open enc:.
	st.SetSealer(legacyOnlySealer{})
	if _, err := st.GetServer(created.ID); err == nil {
		t.Fatal("expected non-AAD sealer to fail on enc2:")
	}
	s2 := sampleServer()
	s2.Name = "legacy-sealer-srv"
	s2.Host = "10.0.0.99"
	s2.DashPassword = "pw"
	c2, err := st.CreateServer(s2)
	if err != nil {
		t.Fatalf("CreateServer with legacy sealer: %v", err)
	}
	got2, err := st.GetServer(c2.ID)
	if err != nil || got2.DashPassword != "pw" {
		t.Fatalf("GetServer with legacy sealer: %+v err=%v", got2, err)
	}
}

func TestServerNotFoundAndCertEdgeCases(t *testing.T) {
	st := testStore(t)

	s := sampleServer()
	s.ID = 99999
	if err := st.UpdateServer(s); !errors.Is(err, ErrNotFound) {
		t.Fatalf("UpdateServer missing: %v", err)
	}
	if err := st.UpdateServerHostKey(99999, "k"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("UpdateServerHostKey missing: %v", err)
	}
	if err := st.UpdateServerDashPassword(99999, "p"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("UpdateServerDashPassword missing: %v", err)
	}
	if err := st.UpdateServerDeployResult(99999, "ready", "0.61.0", 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("UpdateServerDeployResult missing: %v", err)
	}
	if err := st.DeleteServer(99999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteServer missing: %v", err)
	}

	if _, err := st.GetCert(99999, "none.example.com"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetCert missing: %v", err)
	}
	if d := (Cert{NotAfter: 0}).DaysRemaining(); d != 0 {
		t.Fatalf("DaysRemaining zero = %d, want 0", d)
	}
	if d := (Cert{NotAfter: time.Now().Add(-48 * time.Hour).Unix()}).DaysRemaining(); d >= 0 {
		t.Fatalf("DaysRemaining expired = %d, want < 0", d)
	}

	if _, err := Open(filepath.Join(t.TempDir(), "missing", "sub", "bad.db")); err == nil {
		t.Fatal("expected Open in missing directory to fail")
	}
}
