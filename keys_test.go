package devicesessions_test

import (
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/hash"
	"go.laravel.com/laraveltest"
	"go.laravel.com/str"

	devicesessions "github.com/kirchDev/laravel-go-device-sessions"
)

var keyPatterns = map[string]*regexp.Regexp{
	"uuid": regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`),
	"ulid": regexp.MustCompile(`^[0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]{26}$`),
}

// makeKeyedUser creates a user keyed by keyType and returns its ID. ULIDs are
// written in lower case, as Laravel's HasUlids writes a users table's keys.
func makeKeyedUser(t testing.TB, client *laraveltest.Client, keyType, email string) string {
	t.Helper()
	id := str.UUID7()
	if keyType == "ulid" {
		id = strings.ToLower(str.ULID())
	}
	hashed, err := hash.Make(client.Context(), password)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := db.Table("users").Insert(client.Context(), db.Values{
		"id": id, "name": "Test", "email": email, "password": hashed, "created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatal(err)
	}

	return id
}

func TestKeyedSetups(t *testing.T) {
	for keyType, app := range map[string]func(t testing.TB) *laraveltest.Client{
		"uuid": func(t testing.TB) *laraveltest.Client { return newKeyedApp[UUIDUser](t, "uuid", nil) },
		"ulid": func(t testing.TB) *laraveltest.Client { return newKeyedApp[ULIDUser](t, "ulid", nil) },
	} {
		t.Run(keyType+" keys resolve a device", func(t *testing.T) {
			client := app(t)
			userID := makeKeyedUser(t, client, keyType, "test@example.com")

			device := resolve(t, client, userID, devicesessions.Visit{UserAgent: chromeOnWindows})

			if !keyPatterns[keyType].MatchString(device.ID) || device.UserID != userID {
				t.Fatalf("device = %+v, want a %s key of user %s", device, keyType, userID)
			}
			if again := resolve(t, client, userID, devicesessions.Visit{DeviceID: device.ID}); again.ID != device.ID {
				t.Errorf("the cookie resolved %s, want %s", again.ID, device.ID)
			}
			if malformed := resolve(t, client, userID, devicesessions.Visit{DeviceID: "42"}); malformed.ID == device.ID {
				t.Error("a malformed cookie resolved the device")
			}
		})
		t.Run(keyType+" keys bind a remember token", func(t *testing.T) {
			client := app(t)
			userID := makeKeyedUser(t, client, keyType, "test@example.com")

			res := client.WithHeader("User-Agent", chromeOnWindows).
				Post("/login", url.Values{"email": {"test@example.com"}, "password": {password}, "remember": {"1"}}).
				AssertOK().AssertCookiePresent("device")
			deviceID := res.Cookie("device").Value

			tokens := rememberTokens(t, client, deviceID)
			if len(tokens) != 1 || !keyPatterns[keyType].MatchString(tokens[0].ID) || tokens[0].DeviceID != deviceID {
				t.Fatalf("tokens = %+v, want one %s-keyed token of device %s", tokens, keyType, deviceID)
			}
			assertBody(t, returning(client, res.Cookie("remember_web").Value, deviceID).Get("/whoami").Body, userID)
			assertBody(t, returning(client, res.Cookie("remember_web").Value, "").Get("/whoami").Body, "")
		})
	}
}
