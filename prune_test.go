package devicesessions_test

import (
	"slices"
	"testing"

	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
)

// revokedAgo revokes the device, and its tokens, the given number of days ago.
func revokedAgo(t testing.TB, client *laraveltest.Client, deviceID string, days int) {
	t.Helper()
	at := client.Now().AddDate(0, 0, -days)
	if _, err := db.Table("user_devices").WhereEq("id", deviceID).Update(client.Context(), db.Values{"revoked_at": at}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Table("user_device_remember_tokens").WhereEq("user_device_id", deviceID).Update(client.Context(), db.Values{"revoked_at": at}); err != nil {
		t.Fatal(err)
	}
}

func TestPruneDeletesDevicesRevokedBeyondTheRetentionWindow(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	old := makeDevice(t, client, user, "Old")
	recent := makeDevice(t, client, user, "Recent")
	active := makeDevice(t, client, user, "Active")
	revokedAgo(t, client, old, 200)
	revokedAgo(t, client, recent, 10)

	client.Command("device-sessions:prune").AssertSuccessful().AssertErrorOutputContains("Pruned 1 revoked devices older than 180 days.")

	client.AssertDatabaseMissing("user_devices", db.Values{"id": old})
	client.AssertDatabaseMissing("user_device_remember_tokens", db.Values{"user_device_id": old})
	client.AssertDatabaseHas("user_devices", db.Values{"id": recent})
	client.AssertDatabaseHas("user_devices", db.Values{"id": active})
}

func TestPruneHonoursTheDaysOption(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	older := makeDevice(t, client, user, "Older")
	newer := makeDevice(t, client, user, "Newer")
	revokedAgo(t, client, older, 10)
	revokedAgo(t, client, newer, 2)

	client.Command("device-sessions:prune --days=5").AssertSuccessful().AssertErrorOutputContains("Pruned 1 revoked devices older than 5 days.")

	client.AssertDatabaseMissing("user_devices", db.Values{"id": older})
	client.AssertDatabaseHas("user_devices", db.Values{"id": newer})

	// The option doesn't stick to the next run.
	client.Command("device-sessions:prune").AssertSuccessful().AssertErrorOutputContains("older than 180 days.")
}

func TestPruneKeepsAtLeastOneDay(t *testing.T) {
	client := newApp(t, nil, laraveltest.Env(map[string]string{"DEVICE_SESSIONS_PRUNE_RETENTION_DAYS": "30"}))
	user := makeUser(t, client, "test@example.com")
	today := makeDevice(t, client, user, "Today")
	revokedAgo(t, client, today, 0)

	client.Command("device-sessions:prune --days=0").AssertSuccessful().AssertErrorOutputContains("Pruned 0 revoked devices older than 1 days.")
	client.Command("device-sessions:prune").AssertSuccessful().AssertErrorOutputContains("older than 30 days.")

	client.AssertDatabaseHas("user_devices", db.Values{"id": today})
}

func TestPruneWorksInChunks(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	ctx := client.Context()
	revoked := client.Now().AddDate(0, 0, -365)
	rows := make([]db.Values, 0, 1100)
	for range 1100 {
		rows = append(rows, db.Values{"user_id": user.ID, "type": "web", "name": "Old", "revoked_at": revoked, "created_at": revoked, "updated_at": revoked})
	}
	for chunk := range slices.Chunk(rows, 250) {
		if err := db.Table("user_devices").Insert(ctx, chunk...); err != nil {
			t.Fatal(err)
		}
	}

	client.Command("device-sessions:prune").AssertSuccessful().AssertErrorOutputContains("Pruned 1100 revoked devices")

	client.AssertDatabaseEmpty("user_devices")
}
