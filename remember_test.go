package devicesessions_test

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/laraveltest"

	devicesessions "github.com/kirchDev/laravel-go-device-sessions"
)

func assertBody(t testing.TB, got, want string) {
	t.Helper()
	if got != want {
		t.Fatalf("body = %q, want %q", got, want)
	}
}

func rememberTokens(t testing.TB, client *laraveltest.Client, deviceID string) []devicesessions.RememberToken {
	t.Helper()
	tokens, err := devicesessions.From(client.Context()).RememberTokens(client.Context(), deviceID)
	if err != nil {
		t.Fatal(err)
	}

	return tokens
}

func activeTokens(all []devicesessions.RememberToken) []devicesessions.RememberToken {
	var active []devicesessions.RememberToken
	for _, token := range all {
		if token.RevokedAt == nil {
			active = append(active, token)
		}
	}

	return active
}

func TestARememberedUserComesBackWithTheDeviceCookie(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")

	remember, deviceID := login(t, client, user)
	if n := count(t, client, "user_devices", func(q *db.Query) *db.Query { return q.WhereEq("user_id", user.ID) }); n != 1 {
		t.Fatalf("devices = %d, want 1", n)
	}

	browser := returning(client, remember, deviceID)
	assertBody(t, browser.Get("/whoami").AssertOK().Body, idOf(user))
	// The remember cookie started a session, which carries the user on.
	assertBody(t, browser.Get("/whoami").Body, idOf(user))
}

func TestARememberCookieWithoutTheDeviceCookieLogsNobodyIn(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	remember, _ := login(t, client, user)

	assertBody(t, returning(client, remember, "").Get("/whoami").Body, "")
}

func TestARememberCookieWithAnotherDevicesCookieLogsNobodyIn(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	remember, _ := login(t, client, user)
	other := makeDevice(t, client, user, "Other")

	assertBody(t, returning(client, remember, other).Get("/whoami").Body, "")
}

func TestARememberLoginBindsAHashedTokenToTheDevice(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	remember, deviceID := login(t, client, user)

	all := rememberTokens(t, client, deviceID)
	if len(all) != 1 || len(activeTokens(all)) != 1 {
		t.Fatalf("tokens = %+v, want one active", all)
	}
	token := rememberedToken(t, remember)
	if all[0].TokenHash != (devicesessions.SHA256TokenHasher{}).Hash(token) {
		t.Errorf("token_hash = %q, want the SHA-256 of the cookie's token", all[0].TokenHash)
	}
	if all[0].ExpiresAt != nil {
		t.Errorf("expires_at = %v, want none without a lifetime", all[0].ExpiresAt)
	}
	if column := rememberColumn(t, client, user); column != nil {
		t.Errorf("users.remember_token = %q, want NULL", *column)
	}
}

func TestEachRememberLoginRotatesTheDevicesToken(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")

	_, deviceID := login(t, client, user)
	if deviceID == "" {
		t.Fatal("the first login set no device cookie")
	}
	second, again := login(t, client, user)
	if again != "" {
		t.Fatalf("the second login set the device cookie to %s, though the browser carried %s", again, deviceID)
	}

	all := rememberTokens(t, client, deviceID)
	active := activeTokens(all)
	if len(all) != 2 || len(active) != 1 {
		t.Fatalf("tokens = %d (%d active), want 2 with 1 active", len(all), len(active))
	}
	if active[0].TokenHash != (devicesessions.SHA256TokenHasher{}).Hash(rememberedToken(t, second)) {
		t.Error("the active token isn't the second login's")
	}
}

func TestARevokedTokenLogsNobodyIn(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	remember, deviceID := login(t, client, user)

	if _, err := db.Table("user_device_remember_tokens").Update(client.Context(), db.Values{"revoked_at": time.Now()}); err != nil {
		t.Fatal(err)
	}

	assertBody(t, returning(client, remember, deviceID).Get("/whoami").Body, "")
}

func TestARevokedDeviceLogsNobodyIn(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	remember, deviceID := login(t, client, user)

	if ok, err := devicesessions.From(client.Context()).Revoke(client.Context(), idOf(user), deviceID); err != nil || !ok {
		t.Fatalf("Revoke = %v, %v", ok, err)
	}

	assertBody(t, returning(client, remember, deviceID).Get("/whoami").Body, "")
}

func TestAnExpiredTokenLogsNobodyIn(t *testing.T) {
	client := newApp(t, []func(*devicesessions.Config){func(cfg *devicesessions.Config) {
		cfg.RememberLifetime = time.Hour
	}})
	user := makeUser(t, client, "test@example.com")
	remember, deviceID := login(t, client, user)

	token := rememberTokens(t, client, deviceID)[0]
	if token.ExpiresAt == nil || !token.ExpiresAt.After(client.Now()) {
		t.Fatalf("expires_at = %v, want a time in the future", token.ExpiresAt)
	}
	assertBody(t, returning(client, remember, deviceID).Get("/whoami").Body, idOf(user))

	client.Travel(2 * time.Hour)
	assertBody(t, returning(client, remember, deviceID).Get("/whoami").Body, "")
}

func TestTheRememberLifetimeIsReadInMinutes(t *testing.T) {
	client := newApp(t, nil, laraveltest.Env(map[string]string{"DEVICE_SESSIONS_REMEMBER_LIFETIME": "60"}))
	user := makeUser(t, client, "test@example.com")
	_, deviceID := login(t, client, user)

	token := rememberTokens(t, client, deviceID)[0]
	if token.ExpiresAt == nil || token.ExpiresAt.Sub(client.Now()).Round(time.Minute) != time.Hour {
		t.Fatalf("expires_at = %v, want an hour from now", token.ExpiresAt)
	}
}

func TestALeftoverRememberTokenColumnIsClearedAndATokenBound(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	if _, err := db.Table("users").WhereEq("id", user.ID).Update(client.Context(), db.Values{"remember_token": "left-over-from-stock-laravel"}); err != nil {
		t.Fatal(err)
	}

	remember, deviceID := login(t, client, user)

	if column := rememberColumn(t, client, user); column != nil {
		t.Errorf("users.remember_token = %q, want NULL", *column)
	}
	if n := count(t, client, "user_device_remember_tokens", nil); n != 1 {
		t.Fatalf("remember tokens = %d, want 1", n)
	}
	assertBody(t, returning(client, remember, deviceID).Get("/whoami").Body, idOf(user))
}

func TestTheTokenStaysOutOfTheUsersTableWhenTheUserIsSaved(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	remember, deviceID := login(t, client, user)

	// A remember login hands the token to auth through the loaded user, and
	// the handler then saves that user whole.
	browser := returning(client, remember, deviceID)
	assertBody(t, browser.Post("/rename-me", url.Values{"name": {"Renamed"}}).Body, "saved")

	// The column is cleared again as soon as the user is loaded next.
	browser.Get("/whoami")
	if column := rememberColumn(t, client, user); column != nil {
		t.Errorf("users.remember_token = %q, want NULL", *column)
	}
}

func TestARememberLoginStampsTheDeviceAndTokenAsUsed(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	remember, deviceID := login(t, client, user)
	if _, err := db.Table("user_devices").Update(client.Context(), db.Values{"last_used_at": client.Now().Add(-24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}

	client.Travel(5 * time.Minute)
	returning(client, remember, deviceID).Get("/whoami")

	stamped := device(t, client, idOf(user), deviceID)
	if stamped.LastUsedAt == nil || client.Now().Sub(*stamped.LastUsedAt) > time.Minute {
		t.Errorf("last_used_at = %v, want now", stamped.LastUsedAt)
	}
	token := rememberTokens(t, client, deviceID)[0]
	if token.LastUsedAt == nil || client.Now().Sub(*token.LastUsedAt) > time.Second {
		t.Errorf("token last_used_at = %v, want now", token.LastUsedAt)
	}
}

func TestALoginWithoutRememberBindsNoToken(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")

	client.Post("/login", url.Values{"email": {user.Email}, "password": {password}}).AssertOK().AssertCookieMissing("remember_web")

	if n := count(t, client, "user_device_remember_tokens", nil); n != 0 {
		t.Errorf("remember tokens = %d, want 0", n)
	}
}

func TestLoggingOutRevokesTheDevicesTokenWithoutCreatingADevice(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	remember, deviceID := login(t, client, user)

	client.Post("/logout", nil).AssertOK()

	if n := count(t, client, "user_devices", nil); n != 1 {
		t.Errorf("devices = %d, want 1", n)
	}
	assertBody(t, returning(client, remember, deviceID).Get("/whoami").Body, "")

	// A user logged in without remember-me and without a device logs out
	// without one too.
	other := makeUser(t, client, "other@example.com")
	phone := client.NewBrowser()
	phone.Post("/login", url.Values{"email": {other.Email}, "password": {password}}).AssertOK()
	phone.Post("/logout", nil).AssertOK()
	if n := count(t, client, "user_devices", func(q *db.Query) *db.Query { return q.WhereEq("user_id", other.ID) }); n != 0 {
		t.Errorf("devices of the other user = %d, want 0", n)
	}
}

func TestAnUnknownUserIsNotFound(t *testing.T) {
	client := newApp(t, nil)
	user, err := devicesessions.Users[User]{}.Find(client.Context(), "999999")
	if err != nil || user != nil {
		t.Fatalf("Find = %v, %v, want nil, nil", user, err)
	}
}

func TestAnEmptyTokenBindsNothing(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")

	if err := (devicesessions.Users[User]{}).UpdateRememberToken(client.Context(), &user, ""); err != nil {
		t.Fatal(err)
	}
	if n := count(t, client, "user_devices", nil); n != 0 {
		t.Errorf("devices = %d, want 0", n)
	}
}

func TestBindingATokenOutsideTheWebGroupFails(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")

	err := (devicesessions.Users[User]{}).UpdateRememberToken(client.Context(), &user, "raw-token")
	var notBound devicesessions.NotBound
	if !asError(err, &notBound) || notBound.StatusCode() != 500 {
		t.Fatalf("UpdateRememberToken = %v, want a NotBound error", err)
	}
}

func TestAPasswordResetFindsTheUserWithoutTheColumnsToken(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	if _, err := db.Table("users").Update(client.Context(), db.Values{"remember_token": "left-over"}); err != nil {
		t.Fatal(err)
	}
	users := devicesessions.Users[User]{}

	found, err := users.FindByEmail(client.Context(), user.Email)
	if err != nil || found == nil || found.ID != user.ID || found.RememberToken != nil {
		t.Fatalf("FindByEmail = %+v, %v, want user %d without a token", found, err, user.ID)
	}
	if missing, err := users.FindByEmail(client.Context(), "nobody@example.com"); err != nil || missing != nil {
		t.Fatalf("FindByEmail of an unknown address = %v, %v, want nil, nil", missing, err)
	}
}

func TestLoggingOutOfTheCurrentDeviceRevokesItsTokenOnly(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	laptop, phone := client.NewBrowser(), client.NewBrowser()
	laptopRemember, laptopDevice := login(t, laptop, user)
	phoneRemember, phoneDevice := login(t, phone, user)

	laptop.Post("/logout-here", nil).AssertOK()

	assertBody(t, returning(client, laptopRemember, laptopDevice).Get("/whoami").Body, "")
	assertBody(t, returning(client, phoneRemember, phoneDevice).Get("/whoami").Body, idOf(user))
	if device(t, client, idOf(user), laptopDevice).RevokedAt != nil {
		t.Error("logging out revoked the device itself")
	}
}

// Forgetful is a user type whose method never returns the token auth needs.
type Forgetful struct{ User }

func (Forgetful) TableName() string         { return "users" }
func (Forgetful) AuthRememberToken() string { return "" }

func TestAUserTypeThatCannotHoldATokenFailsTheRememberLogin(t *testing.T) {
	client := newKeyedApp[Forgetful](t, "id", nil)
	user := makeUser(t, client, "test@example.com")

	res := client.Post("/login", url.Values{"email": {user.Email}, "password": {password}, "remember": {"1"}}).AssertStatus(500)
	if res.Cause == nil || !strings.Contains(res.Cause.Error(), "RememberToken field") {
		t.Fatalf("cause = %v, want it to name the RememberToken field", res.Cause)
	}
}
