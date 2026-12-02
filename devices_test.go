package devicesessions_test

import (
	"net/url"
	"slices"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/eventtest"
	"go.laravel.com/laraveltest"

	devicesessions "github.com/kirchDev/laravel-go-device-sessions"
)

func resolve(t testing.TB, client *laraveltest.Client, userID string, visit devicesessions.Visit) devicesessions.Device {
	t.Helper()
	device, err := devicesessions.DefaultResolver{}.ResolveOrCreate(client.Context(), userID, visit)
	if err != nil {
		t.Fatal(err)
	}

	return device
}

func TestResolvingCreatesADeviceWithItsNameOSFamilyAndMaskedIP(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")

	device := resolve(t, client, idOf(user), devicesessions.Visit{UserAgent: chromeOnWindows, IP: clientIP})

	if device.UserID != idOf(user) || device.Type != devicesessions.TypeWeb || device.Name != "Chrome on Windows" {
		t.Errorf("device = %+v, want user %s's web device named Chrome on Windows", device, idOf(user))
	}
	if device.OSFamily == nil || *device.OSFamily != devicesessions.OSWindows {
		t.Errorf("os_family = %v, want windows", device.OSFamily)
	}
	if device.IPAddress == nil || *device.IPAddress != "203.0.113.0" {
		t.Errorf("ip_address = %v, want 203.0.113.0", device.IPAddress)
	}
	if device.UserAgent == nil || *device.UserAgent != chromeOnWindows {
		t.Errorf("user_agent = %v, want the header", device.UserAgent)
	}
}

func TestResolvingReusesTheDeviceTheCookieNames(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	first := resolve(t, client, idOf(user), devicesessions.Visit{UserAgent: chromeOnWindows, IP: clientIP})

	again := resolve(t, client, idOf(user), devicesessions.Visit{DeviceID: first.ID, UserAgent: "Mozilla/5.0 (Macintosh; Mac OS X) Firefox/120.0", IP: "198.51.100.7"})

	if again.ID != first.ID {
		t.Fatalf("device = %s, want %s", again.ID, first.ID)
	}
	if again.OSFamily == nil || *again.OSFamily != devicesessions.OSMacOS || *again.IPAddress != "198.51.100.0" {
		t.Errorf("the device kept stale details: %+v", again)
	}
	if again.Name != first.Name {
		t.Errorf("name = %q, want the name given at creation, %q", again.Name, first.Name)
	}
	if n := count(t, client, "user_devices", nil); n != 1 {
		t.Errorf("devices = %d, want 1", n)
	}
}

func TestResolvingBridgesTheRequestsBeforeTheCookieReturnsThroughTheSession(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	visit := devicesessions.Visit{UserAgent: chromeOnWindows, IP: clientIP, SessionID: "session-1"}

	first := resolve(t, client, idOf(user), visit)
	again := resolve(t, client, idOf(user), visit)
	other := resolve(t, client, idOf(user), devicesessions.Visit{UserAgent: chromeOnWindows, IP: clientIP, SessionID: "session-2"})

	if again.ID != first.ID {
		t.Errorf("the same session resolved %s, then %s", first.ID, again.ID)
	}
	if other.ID == first.ID {
		t.Error("another session reused the device")
	}
}

func TestTheBootstrapEntryExpires(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	visit := devicesessions.Visit{UserAgent: chromeOnWindows, SessionID: "session-1"}

	first := resolve(t, client, idOf(user), visit)
	client.Travel(2 * time.Minute)

	if again := resolve(t, client, idOf(user), visit); again.ID == first.ID {
		t.Error("the session reused its device after the bootstrap window")
	}
}

func TestResolvingNeverReusesAnotherUsersDevice(t *testing.T) {
	client := newApp(t, nil)
	owner := makeUser(t, client, "owner@example.com")
	other := makeUser(t, client, "other@example.com")
	owned := makeDevice(t, client, owner, "Owner's laptop")

	device := resolve(t, client, idOf(other), devicesessions.Visit{DeviceID: owned, UserAgent: chromeOnWindows})

	if device.ID == owned || device.UserID != idOf(other) {
		t.Fatalf("device = %+v, want a new device of user %s", device, idOf(other))
	}
}

func TestResolvingNeverReusesARevokedDevice(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	revoked := makeDevice(t, client, user, "Old")
	if _, err := devicesessions.From(client.Context()).Revoke(client.Context(), idOf(user), revoked); err != nil {
		t.Fatal(err)
	}

	if device := resolve(t, client, idOf(user), devicesessions.Visit{DeviceID: revoked}); device.ID == revoked {
		t.Fatal("resolved the revoked device")
	}
}

func TestResolvingIgnoresAMalformedCookie(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")

	device := resolve(t, client, idOf(user), devicesessions.Visit{DeviceID: "1 or 1=1"})

	if device.ID == "" || device.Name != "Unknown device" {
		t.Fatalf("device = %+v, want a new unnamed device", device)
	}
	if device.UserAgent != nil || device.IPAddress != nil || device.OSFamily == nil || *device.OSFamily != devicesessions.OSUnknown {
		t.Errorf("device = %+v, want no user agent or address, family unknown", device)
	}
}

func TestRevokeRevokesTheDeviceAndItsActiveTokens(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	deviceID := makeDevice(t, client, user, "Laptop")
	s := devicesessions.From(client.Context())

	ok, err := s.Revoke(client.Context(), idOf(user), deviceID)
	if err != nil || !ok {
		t.Fatalf("Revoke = %v, %v", ok, err)
	}

	if device(t, client, idOf(user), deviceID).RevokedAt == nil {
		t.Error("the device isn't revoked")
	}
	if active := activeTokens(rememberTokens(t, client, deviceID)); len(active) != 0 {
		t.Errorf("active tokens = %d, want 0", len(active))
	}
	if ok, _ := s.Revoke(client.Context(), idOf(user), deviceID); ok {
		t.Error("revoking a revoked device reported true")
	}
}

func TestRevokeRefusesAnotherUsersDevice(t *testing.T) {
	client := newApp(t, nil)
	owner := makeUser(t, client, "owner@example.com")
	other := makeUser(t, client, "other@example.com")
	owned := makeDevice(t, client, owner, "Laptop")

	ok, err := devicesessions.From(client.Context()).Revoke(client.Context(), idOf(other), owned)
	if err != nil || ok {
		t.Fatalf("Revoke = %v, %v, want false", ok, err)
	}
	if device(t, client, idOf(owner), owned).RevokedAt != nil {
		t.Error("another user revoked the device")
	}
}

func TestRevokeOthersKeepsTheCurrentDevice(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	other := makeUser(t, client, "other@example.com")
	current := makeDevice(t, client, user, "Current")
	stale := makeDevice(t, client, user, "Stale")
	foreign := makeDevice(t, client, other, "Foreign")
	s := devicesessions.From(client.Context())

	if err := s.RevokeOthers(client.Context(), idOf(user), current); err != nil {
		t.Fatal(err)
	}

	if device(t, client, idOf(user), current).RevokedAt != nil {
		t.Error("the current device was revoked")
	}
	if device(t, client, idOf(user), stale).RevokedAt == nil || len(activeTokens(rememberTokens(t, client, stale))) != 0 {
		t.Error("the other device or its token is still active")
	}
	if device(t, client, idOf(other), foreign).RevokedAt != nil {
		t.Error("another user's device was revoked")
	}
}

func TestRevokeOthersWithoutACurrentDeviceRevokesNothing(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	deviceID := makeDevice(t, client, user, "Laptop")

	if err := devicesessions.From(client.Context()).RevokeOthers(client.Context(), idOf(user), " "); err != nil {
		t.Fatal(err)
	}
	if device(t, client, idOf(user), deviceID).RevokedAt != nil {
		t.Error("a device was revoked")
	}
}

func TestListReturnsActiveDevicesMostRecentlySeenFirst(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	other := makeUser(t, client, "other@example.com")
	older := makeDevice(t, client, user, "Older")
	newer := makeDevice(t, client, user, "Newer")
	never := makeDevice(t, client, user, "Never seen")
	revoked := makeDevice(t, client, user, "Revoked")
	makeDevice(t, client, other, "Foreign")
	ctx := client.Context()
	now := time.Now().UTC()
	for id, seen := range map[string]time.Time{older: now.Add(-2 * time.Hour), newer: now.Add(-time.Minute)} {
		if _, err := db.Table("user_devices").WhereEq("id", id).Update(ctx, db.Values{"last_seen_at": seen}); err != nil {
			t.Fatal(err)
		}
	}
	s := devicesessions.From(ctx)
	if _, err := s.Revoke(ctx, idOf(user), revoked); err != nil {
		t.Fatal(err)
	}

	devices, err := s.List(ctx, idOf(user))
	if err != nil {
		t.Fatal(err)
	}

	var got []string
	for _, d := range devices {
		got = append(got, d.ID)
	}
	if want := []string{newer, older, never}; !slices.Equal(got, want) {
		t.Fatalf("List = %v, want %v", got, want)
	}
	all, _ := s.Devices(ctx, idOf(user))
	if len(all) != 4 {
		t.Errorf("Devices = %d, want 4 with the revoked one", len(all))
	}
}

func TestRenameRenamesAnActiveDeviceTheUserOwns(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	other := makeUser(t, client, "other@example.com")
	deviceID := makeDevice(t, client, user, "Laptop")
	s := devicesessions.From(client.Context())

	renamed, err := s.Rename(client.Context(), idOf(user), deviceID, "  Work laptop  ")
	if err != nil || renamed == nil || renamed.Name != "Work laptop" {
		t.Fatalf("Rename = %+v, %v, want the trimmed name", renamed, err)
	}
	if foreign, err := s.Rename(client.Context(), idOf(other), deviceID, "Mine now"); err != nil || foreign != nil {
		t.Fatalf("another user's Rename = %+v, %v, want nil", foreign, err)
	}
	if device(t, client, idOf(user), deviceID).Name != "Work laptop" {
		t.Error("another user renamed the device")
	}
}

func TestRenameLeavesARevokedDeviceAlone(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	deviceID := makeDevice(t, client, user, "Laptop")
	s := devicesessions.From(client.Context())
	if _, err := s.Revoke(client.Context(), idOf(user), deviceID); err != nil {
		t.Fatal(err)
	}

	if renamed, err := s.Rename(client.Context(), idOf(user), deviceID, "New"); err != nil || renamed != nil {
		t.Fatalf("Rename = %+v, %v, want nil", renamed, err)
	}
	if device(t, client, idOf(user), deviceID).Name != "Laptop" {
		t.Error("the revoked device was renamed")
	}
}

func TestDeviceAnswersNotFoundForAnotherUsersDevice(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	other := makeUser(t, client, "other@example.com")
	owned := makeDevice(t, client, user, "Laptop")
	foreign := makeDevice(t, client, other, "Foreign")

	client.ActingAs(&user).Get("/devices/"+owned).AssertOK().AssertJSONPath("name", "Laptop")
	client.ActingAs(&user).Get("/devices/" + foreign).AssertNotFound()
	client.ActingAs(&user).Get("/devices/not-a-key").AssertNotFound()
}

func TestTouchWritesBothTimestampsAndDispatchesDeviceTouched(t *testing.T) {
	client := newApp(t, nil)
	events := eventtest.New(client, eventtest.Only(devicesessions.DeviceTouched{}))
	user := makeUser(t, client, "test@example.com")
	d := device(t, client, idOf(user), makeDevice(t, client, user, "Laptop"))

	if err := devicesessions.From(client.Context()).Touch(client.Context(), idOf(user), d); err != nil {
		t.Fatal(err)
	}

	touched := device(t, client, idOf(user), d.ID)
	if touched.LastSeenAt == nil || touched.LastUsedAt == nil {
		t.Errorf("device = %+v, want both timestamps written", touched)
	}
	events.AssertDispatched(func(e devicesessions.DeviceTouched) bool {
		return e.UserID == idOf(user) && e.Device.ID == d.ID && e.Device.LastSeenAt != nil
	})
}

func TestTouchIsThrottledWithinTheWindow(t *testing.T) {
	client := newApp(t, nil)
	events := eventtest.New(client, eventtest.Only(devicesessions.DeviceTouched{}))
	user := makeUser(t, client, "test@example.com")
	d := device(t, client, idOf(user), makeDevice(t, client, user, "Laptop"))
	s := devicesessions.From(client.Context())

	for range 3 {
		if err := s.Touch(client.Context(), idOf(user), d); err != nil {
			t.Fatal(err)
		}
	}
	events.AssertDispatchedTimes[devicesessions.DeviceTouched](1)

	client.Travel(61 * time.Second)
	if err := s.Touch(client.Context(), idOf(user), d); err != nil {
		t.Fatal(err)
	}
	events.AssertDispatchedTimes[devicesessions.DeviceTouched](2)
}

func TestAZeroThrottleTouchesEveryTime(t *testing.T) {
	client := newApp(t, nil, laraveltest.Env(map[string]string{"DEVICE_SESSIONS_CACHE_LAST_SEEN_THROTTLE": "0"}))
	events := eventtest.New(client, eventtest.Only(devicesessions.DeviceTouched{}))
	user := makeUser(t, client, "test@example.com")
	d := device(t, client, idOf(user), makeDevice(t, client, user, "Laptop"))

	for range 3 {
		if err := devicesessions.From(client.Context()).Touch(client.Context(), idOf(user), d); err != nil {
			t.Fatal(err)
		}
	}
	events.AssertDispatchedTimes[devicesessions.DeviceTouched](3)
}

func TestTrackResolvesTheDeviceMakesItCurrentAndSetsTheCookie(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")

	res := client.ActingAs(&user).WithHeader("User-Agent", chromeOnWindows).Get("/devices").AssertOK().AssertCookiePresent("device")

	current := res.JSON[map[string]any]()["current"]
	if current == "" || current != res.Cookie("device").Value {
		t.Fatalf("current = %v, cookie = %q", current, res.Cookie("device").Value)
	}
	if d := device(t, client, idOf(user), res.Cookie("device").Value); d.LastSeenAt == nil {
		t.Error("the device wasn't touched")
	}
}

func TestTrackDoesNothingForAGuest(t *testing.T) {
	client := newApp(t, nil)

	res := client.Get("/tracked").AssertOK().AssertCookieMissing("device")

	assertBody(t, res.Body, "")
	if n := count(t, client, "user_devices", nil); n != 0 {
		t.Errorf("devices = %d, want 0", n)
	}
}

func TestTrackKeepsAMatchingCookie(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	deviceID := makeDevice(t, client, user, "Laptop")

	res := client.ActingAs(&user).WithCookie("device", deviceID).Get("/tracked").AssertOK().AssertCookieMissing("device")

	assertBody(t, res.Body, deviceID)
}

func TestARememberedBrowserIsTrackedOnItsOwnDevice(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	remember, deviceID := login(t, client, user)

	res := returning(client, remember, deviceID).Get("/devices").AssertOK().AssertCookieMissing("device")

	if current := res.JSON[map[string]any]()["current"]; current != deviceID {
		t.Fatalf("current = %v, want %s", current, deviceID)
	}
	if n := count(t, client, "user_devices", nil); n != 1 {
		t.Errorf("devices = %d, want 1", n)
	}
}

func TestBindDeviceQueuesTheCookieBeforeTheLoginCompletes(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	browser := client.NewBrowser().WithHeader("User-Agent", chromeOnWindows)

	res := browser.Post("/challenge", url.Values{"user": {idOf(user)}}).AssertOK().AssertCookiePresent("device")
	assertBody(t, res.Body, res.Cookie("device").Value)

	// The two-factor step completes the login on the device the challenge
	// bound, not on a second one.
	remember := browser.Post("/login", url.Values{"email": {user.Email}, "password": {password}, "remember": {"1"}}).
		AssertOK().AssertCookieMissing("device").Cookie("remember_web").Value
	if n := count(t, client, "user_devices", nil); n != 1 {
		t.Fatalf("devices = %d, want 1", n)
	}
	assertBody(t, returning(client, remember, res.Body).Get("/whoami").Body, idOf(user))
}

func TestBindDeviceRefusesAnUnknownUserKey(t *testing.T) {
	client := newApp(t, nil)

	client.NewBrowser().Post("/challenge", url.Values{"user": {"not-an-id"}}).AssertStatus(500).AssertCookieMissing("device")
}

func TestWithoutBindRememberMeLoginsFail(t *testing.T) {
	client := newApp(t, nil, laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		appMiddleware := options.Middleware
		options.Middleware = func(m *laravel.Middleware, cfg *config.Config) {
			m.Web.Remove(devicesessions.Bind{})
			appMiddleware(m, cfg)
		}
	}))
	user := makeUser(t, client, "test@example.com")

	res := client.Post("/login", url.Values{"email": {user.Email}, "password": {password}, "remember": {"1"}}).AssertStatus(500)

	var notBound devicesessions.NotBound
	if !asError(res.Cause, &notBound) {
		t.Fatalf("cause = %v, want a NotBound error", res.Cause)
	}
	client.NewBrowser().Post("/challenge", url.Values{"user": {idOf(user)}}).AssertStatus(500)
}
