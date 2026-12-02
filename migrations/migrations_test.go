package migrations_test

import (
	"testing"

	"go.laravel.com/db"

	"github.com/kirchDev/laravel-go-device-sessions/migrations"
)

func TestTheMigrationsCarryTheLaravelPackagesNamesInOrder(t *testing.T) {
	want := []string{
		"0001_01_01_000001_create_user_devices_table",
		"0001_01_01_000002_create_user_device_remember_tokens_table",
	}
	for _, set := range [][]string{names(migrations.All), names(migrations.For(migrations.Schema{DevicesTable: "devices", RememberTokensTable: "tokens"}))} {
		if len(set) != len(want) {
			t.Fatalf("migrations = %v, want %v", set, want)
		}
		for i := range want {
			if set[i] != want[i] {
				t.Errorf("migration %d = %q, want %q", i, set[i], want[i])
			}
		}
	}
}

func TestTheDefaultSchemaMatchesTheDefaultSettings(t *testing.T) {
	want := migrations.Schema{
		UsersTable: "users", DevicesTable: "user_devices", RememberTokensTable: "user_device_remember_tokens",
		UserForeignKey: "user_id", PrimaryKey: "id", UserKey: "id",
	}
	if migrations.Default != want {
		t.Errorf("Default = %+v, want %+v", migrations.Default, want)
	}
}

func names(set []db.Migration) []string {
	out := make([]string, 0, len(set))
	for _, m := range set {
		out = append(out, m.Name)
	}

	return out
}
