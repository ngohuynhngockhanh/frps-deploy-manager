package store

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestAPIKeysCRUDAndLookup(t *testing.T) {
	st := testStore(t)

	if _, err := st.GetAdminUser(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetAdminUser initial: want ErrNotFound, got %v", err)
	}

	admin, err := st.CreateAppUser("admin", "h-admin", RoleAdmin, false)
	if err != nil {
		t.Fatalf("CreateAppUser admin: %v", err)
	}
	mgr, err := st.CreateAppUser("mgr", "h-mgr", RoleManager, false)
	if err != nil {
		t.Fatalf("CreateAppUser mgr: %v", err)
	}

	gotAdmin, err := st.GetAdminUser()
	if err != nil || gotAdmin.ID != admin.ID {
		t.Fatalf("GetAdminUser: %+v err=%v", gotAdmin, err)
	}

	if ValidAPIKeyName("") || ValidAPIKeyName("bad name") || ValidAPIKeyName("bad/name") {
		t.Fatal("ValidAPIKeyName accepted invalid names")
	}
	if !ValidAPIKeyName("inut-fk3u-plc_01.prod") {
		t.Fatal("ValidAPIKeyName rejected valid name")
	}

	// Non-admin user cannot own an API key.
	if _, _, err := st.CreateAPIKey("mgr-key", mgr.ID); err == nil {
		t.Fatal("expected CreateAPIKey for manager to fail")
	}
	if _, _, err := st.CreateAPIKey("bad name!", admin.ID); err == nil {
		t.Fatal("expected CreateAPIKey with invalid name to fail")
	}

	ak1, raw1, err := st.CreateAPIKey("inut-fk3u-plc", admin.ID)
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	if ak1.ID == 0 || ak1.Name != "inut-fk3u-plc" || !strings.HasPrefix(raw1, APIKeyPrefix) || len(raw1) != len(APIKeyPrefix)+48 {
		t.Fatalf("unexpected CreateAPIKey result: %+v rawLen=%d", ak1, len(raw1))
	}
	if !strings.HasPrefix(raw1, ak1.KeyPrefix) {
		t.Fatalf("KeyPrefix %q does not match rawKey %q", ak1.KeyPrefix, raw1)
	}

	// Duplicate name fails.
	if _, _, err := st.CreateAPIKey("inut-fk3u-plc", admin.ID); err == nil {
		t.Fatal("expected duplicate API key name error")
	}

	ak2, raw2, err := st.CreateAPIKey("ci-runner", admin.ID)
	if err != nil {
		t.Fatalf("CreateAPIKey second: %v", err)
	}

	list, err := st.ListAPIKeys()
	if err != nil || len(list) != 2 {
		t.Fatalf("ListAPIKeys: len=%d err=%v", len(list), err)
	}
	// Newest ID comes first on same-second timestamps.
	if list[0].ID != ak2.ID || list[1].ID != ak1.ID {
		t.Fatalf("unexpected ListAPIKeys order: %+v", list)
	}

	// Lookup valid raw key.
	foundK, foundU, err := st.GetAPIKeyByRaw(raw1)
	if err != nil || foundK.ID != ak1.ID || foundU.ID != admin.ID || foundU.Role != RoleAdmin {
		t.Fatalf("GetAPIKeyByRaw: k=%+v u=%+v err=%v", foundK, foundU, err)
	}

	// Invalid formats & wrong secret fail.
	badInputs := []string{
		"",
		"wrong_prefix_" + strings.Repeat("a", 48),
		APIKeyPrefix + "short",
		raw1[:len(raw1)-1] + "0",
	}
	if badInputs[3] == raw1 {
		badInputs[3] = raw1[:len(raw1)-1] + "1"
	}
	for _, bad := range badInputs {
		if _, _, err := st.GetAPIKeyByRaw(bad); !errors.Is(err, ErrNotFound) {
			t.Fatalf("GetAPIKeyByRaw(%q): want ErrNotFound, got %v", bad, err)
		}
	}

	// Touch last_used_at.
	ts := time.Now().Unix()
	if err := st.TouchAPIKeyLastUsed(ak1.ID, ts); err != nil {
		t.Fatalf("TouchAPIKeyLastUsed: %v", err)
	}
	foundK2, _, err := st.GetAPIKeyByRaw(raw1)
	if err != nil || foundK2.LastUsedAt != ts {
		t.Fatalf("after TouchAPIKeyLastUsed: %+v err=%v", foundK2, err)
	}

	// Demoted user fails closed on GetAPIKeyByRaw.
	if _, err := st.DB().Exec(`DROP INDEX IF EXISTS idx_app_users_single_admin`); err != nil {
		t.Fatalf("drop admin index: %v", err)
	}
	if _, err := st.DB().Exec(`UPDATE app_users SET role = ? WHERE id = ?`, RoleManager, admin.ID); err != nil {
		t.Fatalf("demote admin: %v", err)
	}
	if _, _, err := st.GetAPIKeyByRaw(raw1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected demoted user key to fail closed, got %v", err)
	}
	if _, err := st.DB().Exec(`UPDATE app_users SET role = ? WHERE id = ?`, RoleAdmin, admin.ID); err != nil {
		t.Fatalf("restore admin: %v", err)
	}

	// Delete by ID & Delete by Name.
	if err := st.DeleteAPIKey(ak1.ID); err != nil {
		t.Fatalf("DeleteAPIKey: %v", err)
	}
	if err := st.DeleteAPIKey(ak1.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteAPIKey missing: %v", err)
	}
	if _, _, err := st.GetAPIKeyByRaw(raw1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted key still resolved: %v", err)
	}

	if err := st.DeleteAPIKeyByName("ci-runner"); err != nil {
		t.Fatalf("DeleteAPIKeyByName: %v", err)
	}
	if err := st.DeleteAPIKeyByName("ci-runner"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteAPIKeyByName missing: %v", err)
	}
	if _, _, err := st.GetAPIKeyByRaw(raw2); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted key 2 still resolved: %v", err)
	}
}
