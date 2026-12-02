package devicesessions_test

import (
	"slices"
	"testing"

	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/schema"
)

func columns(t testing.TB, client *laraveltest.Client, table string) map[string]bool {
	t.Helper()
	info, err := schema.Columns(client.Context(), table)
	if err != nil {
		t.Fatal(err)
	}
	nullable := map[string]bool{}
	for _, column := range info {
		nullable[column.Name] = column.Nullable
	}

	return nullable
}

func indexes(t testing.TB, client *laraveltest.Client, table string) map[string][]string {
	t.Helper()
	info, err := schema.Indexes(client.Context(), table)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string][]string{}
	for _, index := range info {
		byName[index.Name] = index.Columns
	}

	return byName
}

func assertColumns(t testing.TB, got map[string]bool, want map[string]bool) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("columns = %v, want %v", got, want)
	}
	for name, nullable := range want {
		if actual, ok := got[name]; !ok || actual != nullable {
			t.Errorf("column %s: present %v, nullable %v; want nullable %v", name, ok, actual, nullable)
		}
	}
}

func assertIndexes(t testing.TB, got map[string][]string, want map[string][]string) {
	t.Helper()
	for name, cols := range want {
		if !slices.Equal(got[name], cols) {
			t.Errorf("index %s = %v, want %v (indexes: %v)", name, got[name], cols, got)
		}
	}
}

func TestTheMigrationsCreateTheLaravelPackagesSchema(t *testing.T) {
	client := newApp(t, nil)

	assertColumns(t, columns(t, client, "user_devices"), map[string]bool{
		"id": false, "user_id": false, "type": false, "os_family": true, "name": false, "user_agent": true, "ip_address": true,
		"last_used_at": true, "last_seen_at": true, "revoked_at": true, "created_at": true, "updated_at": true,
	})
	assertIndexes(t, indexes(t, client, "user_devices"), map[string][]string{
		"user_devices_user_type_index":    {"user_id", "type"},
		"user_devices_user_index":         {"user_id"},
		"user_devices_os_family_index":    {"os_family"},
		"user_devices_last_used_at_index": {"last_used_at"},
		"user_devices_last_seen_at_index": {"last_seen_at"},
		"user_devices_revoked_at_index":   {"revoked_at"},
	})
	assertColumns(t, columns(t, client, "user_device_remember_tokens"), map[string]bool{
		"id": false, "user_device_id": false, "token_hash": false, "expires_at": true, "last_used_at": true,
		"revoked_at": true, "created_at": true, "updated_at": true,
	})
	assertIndexes(t, indexes(t, client, "user_device_remember_tokens"), map[string][]string{
		"remember_tokens_device_index":                 {"user_device_id"},
		"user_device_remember_tokens_token_hash_index": {"token_hash"},
		"user_device_remember_tokens_expires_at_index": {"expires_at"},
		"user_device_remember_tokens_revoked_at_index": {"revoked_at"},
	})
}

func TestTheMigrationsFollowTheTableAndColumnSettings(t *testing.T) {
	client := newApp(t, nil, laraveltest.Env(map[string]string{
		"DEVICE_SESSIONS_TABLE_DEVICES":         "browsers",
		"DEVICE_SESSIONS_TABLE_REMEMBER_TOKENS": "browser_tokens",
		"DEVICE_SESSIONS_USER_FOREIGN_KEY":      "owner_id",
	}))
	user := makeUser(t, client, "test@example.com")

	if got := columns(t, client, "browsers"); !got["os_family"] || len(got) != 12 {
		t.Fatalf("browsers columns = %v", got)
	}
	if _, ok := columns(t, client, "browsers")["owner_id"]; !ok {
		t.Error("the foreign key column isn't owner_id")
	}
	// The fixed index names don't follow the table's name.
	assertIndexes(t, indexes(t, client, "browsers"), map[string][]string{"user_devices_user_type_index": {"owner_id", "type"}})
	assertIndexes(t, indexes(t, client, "browser_tokens"), map[string][]string{"remember_tokens_device_index": {"user_device_id"}})

	for _, table := range []string{"user_devices", "user_device_remember_tokens"} {
		if ok, _ := schema.HasTable(client.Context(), table); ok {
			t.Errorf("the default table %s exists too", table)
		}
	}

	// The package's queries follow the settings as well.
	remember, deviceID := login(t, client, user)
	assertBody(t, returning(client, remember, deviceID).Get("/whoami").Body, idOf(user))
	if d := device(t, client, idOf(user), deviceID); d.UserID != idOf(user) {
		t.Errorf("device = %+v, want user %s's", d, idOf(user))
	}
	client.Command("device-sessions:prune").AssertSuccessful()
}

func TestDeletingAUserDeletesItsDevicesAndTokens(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	makeDevice(t, client, user, "Laptop")

	if _, err := db.Table("users").WhereEq("id", user.ID).Delete(client.Context()); err != nil {
		t.Fatal(err)
	}

	client.AssertDatabaseEmpty("user_devices")
	client.AssertDatabaseEmpty("user_device_remember_tokens")
}
