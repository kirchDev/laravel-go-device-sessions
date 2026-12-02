package devicesessions_test

import (
	"net/url"
	"testing"

	"go.laravel.com/event"
	"go.laravel.com/laraveltest"

	devicesessions "github.com/kirchDev/laravel-go-device-sessions"
)

func TestOtherDeviceLogoutRevokesTheOtherDevices(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	current := makeDevice(t, client, user, "Current")
	other := makeDevice(t, client, user, "Other")

	if err := event.Dispatch(client.Context(), devicesessions.OtherDeviceLogout{UserID: idOf(user), CurrentDeviceID: current}); err != nil {
		t.Fatal(err)
	}

	if device(t, client, idOf(user), current).RevokedAt != nil {
		t.Error("the current device was revoked")
	}
	if device(t, client, idOf(user), other).RevokedAt == nil {
		t.Error("the other device is still active")
	}
}

func TestOtherDeviceLogoutFallsBackToTheDeviceCookie(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	current := makeDevice(t, client, user, "Current")
	other := makeDevice(t, client, user, "Other")

	client.WithCookie("device", current).Post("/dispatch-logout", url.Values{"user": {idOf(user)}}).AssertOK()

	if device(t, client, idOf(user), current).RevokedAt != nil {
		t.Error("the cookie's device was revoked")
	}
	if device(t, client, idOf(user), other).RevokedAt == nil {
		t.Error("the other device is still active")
	}
}

func TestOtherDeviceLogoutWithoutACurrentDeviceRevokesNothing(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	deviceID := makeDevice(t, client, user, "Laptop")

	client.Post("/dispatch-logout", url.Values{"user": {idOf(user)}}).AssertOK()
	if err := event.Dispatch(client.Context(), devicesessions.OtherDeviceLogout{UserID: idOf(user)}); err != nil {
		t.Fatal(err)
	}

	if device(t, client, idOf(user), deviceID).RevokedAt != nil {
		t.Error("a device was revoked without a current one")
	}
}

func TestDisabledEventsLeaveTheDevicesAlone(t *testing.T) {
	for name, env := range map[string]string{
		"events":     "DEVICE_SESSIONS_EVENTS_ENABLED",
		"revocation": "DEVICE_SESSIONS_REVOKE_OTHER_DEVICES_ON_OTHER_DEVICE_LOGOUT",
	} {
		t.Run(name, func(t *testing.T) {
			client := newApp(t, nil, laraveltest.Env(map[string]string{env: "false"}))
			user := makeUser(t, client, "test@example.com")
			current := makeDevice(t, client, user, "Current")
			other := makeDevice(t, client, user, "Other")

			if err := event.Dispatch(client.Context(), devicesessions.OtherDeviceLogout{UserID: idOf(user), CurrentDeviceID: current}); err != nil {
				t.Fatal(err)
			}
			if device(t, client, idOf(user), other).RevokedAt != nil {
				t.Error("the other device was revoked")
			}
		})
	}
}

func TestLogoutOtherDevicesLogsOutAndRevokesTheOtherBrowsers(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	laptop := client.NewBrowser()
	_, laptopDevice := login(t, laptop, user)
	phone := client.NewBrowser()
	phoneRemember, phoneDevice := login(t, phone, user)

	laptop.Post("/logout-others", url.Values{"password": {password}}).AssertOK()

	if device(t, client, idOf(user), laptopDevice).RevokedAt != nil {
		t.Error("the laptop was revoked")
	}
	if device(t, client, idOf(user), phoneDevice).RevokedAt == nil {
		t.Error("the phone is still active")
	}
	assertBody(t, phone.Get("/whoami").Body, "")
	assertBody(t, returning(client, phoneRemember, phoneDevice).Get("/whoami").Body, "")
	assertBody(t, laptop.Get("/whoami").Body, idOf(user))
}

func TestLogoutOtherDevicesKeepsTheRememberedBrowserLoggedIn(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	laptop := client.NewBrowser()
	_, laptopDevice := login(t, laptop, user)

	res := laptop.Post("/logout-others", url.Values{"password": {password}}).AssertOK()

	// The password change renews the remember cookie, bound to the same
	// device.
	remember := res.Cookie("remember_web")
	if remember == nil {
		t.Fatal("the remember cookie wasn't renewed")
	}
	assertBody(t, returning(client, remember.Value, laptopDevice).Get("/whoami").Body, idOf(user))
	if n := count(t, client, "user_devices", nil); n != 1 {
		t.Errorf("devices = %d, want 1", n)
	}
}
