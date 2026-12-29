package devicesessions_test

import (
	"net/url"
	"testing"

	"go.laravel.com/laraveltest"
)

func TestDisabledEventsLeaveTheDevicesAlone(t *testing.T) {
	for name, env := range map[string]string{
		"events":     "DEVICE_SESSIONS_EVENTS_ENABLED",
		"revocation": "DEVICE_SESSIONS_REVOKE_OTHER_DEVICES_ON_OTHER_DEVICE_LOGOUT",
	} {
		t.Run(name, func(t *testing.T) {
			client := newApp(t, nil, laraveltest.Env(map[string]string{env: "false"}))
			user := makeUser(t, client, "test@example.com")
			other := makeDevice(t, client, user, "Other")
			login(t, client, user)

			client.Post("/logout-others", url.Values{"password": {password}}).AssertOK()

			if device(t, client, idOf(user), other).RevokedAt != nil {
				t.Error("the other device was revoked")
			}
		})
	}
}

func TestLoggingOutOtherDevicesRevokesTheOtherBrowsers(t *testing.T) {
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

func TestLoggingOutOtherDevicesNeedsThePassword(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	other := makeDevice(t, client, user, "Other")
	login(t, client, user)

	client.WithoutRedirects().Post("/logout-others", url.Values{"password": {"wrong"}}).AssertInvalid("password")

	if device(t, client, idOf(user), other).RevokedAt != nil {
		t.Error("a wrong password revoked the other device")
	}
}

func TestLoggingOutOtherDevicesKeepsTheRememberedBrowserLoggedIn(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	laptop := client.NewBrowser()
	_, laptopDevice := login(t, laptop, user)

	res := laptop.Post("/logout-others", url.Values{"password": {password}}).AssertOK()

	// The new password hash renews the remember cookie, bound to the same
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

func TestLoggingOutOtherDevicesWithoutACurrentDeviceRevokesNothing(t *testing.T) {
	client := newApp(t, nil)
	user := makeUser(t, client, "test@example.com")
	deviceID := makeDevice(t, client, user, "Laptop")
	client.Post("/login", url.Values{"email": {user.Email}, "password": {password}}).AssertOK()

	client.Post("/untracked-logout-others", url.Values{"password": {password}}).AssertOK()

	if device(t, client, idOf(user), deviceID).RevokedAt != nil {
		t.Error("a device was revoked without a current one")
	}
}
