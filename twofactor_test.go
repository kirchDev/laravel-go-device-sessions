package devicesessions_test

import (
	"net/url"
	"strings"
	"testing"

	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	devicesessions "github.com/kirchDev/laravel-go-device-sessions"
)

// TwoFactorUser is a user who can protect the account with an authenticator
// app.
type TwoFactorUser struct {
	ID            int64
	Name          string
	Email         string
	Password      string
	RememberToken *string
	TwoFactor     *crypt.Encrypted[auth.TwoFactorCredentials]
}

func (TwoFactorUser) TableName() string           { return "users" }
func (u TwoFactorUser) AuthIdentifier() string    { return formatID(u.ID) }
func (u TwoFactorUser) AuthPassword() string      { return u.Password }
func (u TwoFactorUser) AuthRememberToken() string { return textOf(u.RememberToken) }
func (u TwoFactorUser) TwoFactorAccount() string  { return u.Email }
func (u TwoFactorUser) TwoFactorCredentials() *auth.TwoFactorCredentials {
	if u.TwoFactor == nil {
		return nil
	}

	return &u.TwoFactor.Value
}

func newTwoFactorApp(t testing.TB, with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()

	options := appOptions[TwoFactorUser]("id", nil)
	options.Routes.Web = func(route *routing.Router, cfg *config.Config) {
		routes[TwoFactorUser](route, cfg)
		twoFactorRoutes(route)
	}

	return startApp(t, options, with...)
}

func twoFactorRoutes(route *routing.Router) {
	act := func(uri string, change func(r *web.Request) error) *routing.Route {
		return route.Post(uri, func(r *web.Request) *web.Response {
			if err := change(r); err != nil {
				return web.Fail(err)
			}

			return web.Text("ok")
		})
	}
	route.Get("/two-factor-challenge", func(*web.Request) *web.Response { return web.Text("code?") }).Name("two-factor.challenge")
	act("/two-factor-challenge", func(r *web.Request) error { return auth.CompleteTwoFactorChallenge(r, r.FormValue("code")) })
	act("/two-factor", auth.EnableTwoFactor)
	act("/two-factor/confirm", func(r *web.Request) error { return auth.ConfirmTwoFactor(r, r.FormValue("code")) })
	act("/two-factor/disable", auth.DisableTwoFactor)
	// Logs in a user the application loaded itself, as after social login.
	act("/social-login", func(r *web.Request) error {
		user, err := model.Find[TwoFactorUser](r, r.FormValue("user"))
		if err != nil {
			return err
		}

		return auth.Login(r, &user, true)
	})
}

// enableTwoFactor turns two-factor authentication on in the browser's session.
func enableTwoFactor(t testing.TB, browser *laraveltest.Client) *webtest.Response {
	t.Helper()
	setup := browser.Post("/two-factor", nil).AssertOK()

	return browser.Post("/two-factor/confirm", url.Values{"code": {setup.TwoFactorCode()}}).AssertOK()
}

// protect gives the user two-factor credentials and returns them.
func protect(t testing.TB, client *laraveltest.Client, user User) auth.TwoFactorCredentials {
	t.Helper()
	credentials, err := auth.GenerateTwoFactorCredentials(client.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := model.Query[TwoFactorUser]().WhereEq("id", user.ID).Update(client.Context(), db.Values{"two_factor": crypt.NewEncrypted(credentials)}); err != nil {
		t.Fatal(err)
	}

	return credentials
}

func TestATwoFactorLoginKeepsOneDevice(t *testing.T) {
	client := newTwoFactorApp(t)
	user := makeUser(t, client, "test@example.com")
	credentials := protect(t, client, user)
	browser := client.NewBrowser().WithHeader("User-Agent", chromeOnWindows).WithoutRedirects()

	challenge := browser.Post("/login", url.Values{"email": {user.Email}, "password": {password}, "remember": {"1"}}).
		AssertRedirect("/two-factor-challenge").AssertCookiePresent("device").AssertCookieMissing("remember_web")
	deviceID := challenge.Cookie("device").Value
	if n := len(rememberTokens(t, client, deviceID)); n != 0 {
		t.Fatalf("the challenge bound %d tokens before the code", n)
	}

	remember := browser.Post("/two-factor-challenge", url.Values{"code": {credentials.CurrentCode(client.Context())}}).
		AssertOK().AssertCookieMissing("device").Cookie("remember_web")
	if remember == nil {
		t.Fatal("the completed login set no remember cookie")
	}

	if n := count(t, client, "user_devices", nil); n != 1 {
		t.Errorf("devices = %d, want 1", n)
	}
	assertBody(t, returning(client, remember.Value, deviceID).Get("/whoami").Body, idOf(user))
	assertBody(t, returning(client, remember.Value, "").Get("/whoami").Body, "")
}

func TestTurningTwoFactorOnAndOffKeepsThisBrowserAndRevokesTheOthers(t *testing.T) {
	client := newTwoFactorApp(t)
	user := makeUser(t, client, "test@example.com")
	laptop := client.NewBrowser()
	_, laptopDevice := login(t, laptop, user)

	for _, change := range []struct {
		name string
		run  func() *webtest.Response
	}{
		{"on", func() *webtest.Response { return enableTwoFactor(t, laptop) }},
		{"off", func() *webtest.Response { return laptop.Post("/two-factor/disable", nil).AssertOK() }},
	} {
		other := makeDevice(t, client, user, "Other "+change.name)

		remember := change.run().Cookie("remember_web")

		if remember == nil {
			t.Fatalf("%s: the remember cookie wasn't renewed", change.name)
		}
		assertBody(t, laptop.Get("/whoami").Body, idOf(user))
		assertBody(t, returning(client, remember.Value, laptopDevice).Get("/whoami").Body, idOf(user))
		if device(t, client, idOf(user), laptopDevice).RevokedAt != nil {
			t.Errorf("%s: this device was revoked", change.name)
		}
		if device(t, client, idOf(user), other).RevokedAt == nil {
			t.Errorf("%s: the other device is still active", change.name)
		}
		if n := len(activeTokens(rememberTokens(t, client, laptopDevice))); n != 1 {
			t.Errorf("%s: active tokens = %d, want 1", change.name, n)
		}
	}
}

// disabled returns an application whose user turned two-factor authentication
// on and off again, and the generation that left in the users table.
func disabled(t testing.TB) (client *laraveltest.Client, user User, generation string) {
	t.Helper()
	client = newTwoFactorApp(t)
	user = makeUser(t, client, "test@example.com")
	browser := client.NewBrowser()
	browser.Post("/login", url.Values{"email": {user.Email}, "password": {password}}).AssertOK()
	enableTwoFactor(t, browser)
	browser.Post("/two-factor/disable", nil).AssertOK()
	assertBody(t, browser.Get("/whoami").Body, idOf(user))

	column := rememberColumn(t, client, user)
	if column == nil || len(*column) != 21 || !strings.HasSuffix(*column, ":") {
		t.Fatalf("users.remember_token = %q, want only a generation", textOf(column))
	}

	return client, user, *column
}

func TestDisablingTwoFactorNeverRevivesAnEarlierSession(t *testing.T) {
	// The cookie driver can't delete another browser's session, so only its
	// password fingerprint ends it.
	client := newTwoFactorApp(t, laraveltest.Env(map[string]string{"SESSION_DRIVER": "cookie"}))
	user := makeUser(t, client, "test@example.com")
	form := url.Values{"email": {user.Email}, "password": {password}}
	idle, laptop := client.NewBrowser(), client.NewBrowser()
	idle.Post("/login", form).AssertOK()
	laptop.Post("/login", form).AssertOK()

	enableTwoFactor(t, laptop)
	laptop.Post("/two-factor/disable", nil).AssertOK()

	assertBody(t, laptop.Get("/whoami").Body, idOf(user))
	assertBody(t, idle.Get("/whoami").Body, "")
}

func TestARememberLoginAfterDisablingTwoFactorBindsATokenOfItsOwn(t *testing.T) {
	client, user, generation := disabled(t)

	laptop, phone := client.NewBrowser(), client.NewBrowser()
	laptopRemember, laptopDevice := login(t, laptop, user)
	phoneRemember, phoneDevice := login(t, phone, user)

	if rememberedToken(t, laptopRemember) == rememberedToken(t, phoneRemember) {
		t.Error("both browsers hold the same token")
	}
	for browser, held := range map[string][2]string{"laptop": {laptopRemember, laptopDevice}, "phone": {phoneRemember, phoneDevice}} {
		if !strings.HasPrefix(rememberedToken(t, held[0]), generation) {
			t.Errorf("%s: the token isn't of generation %s", browser, generation)
		}
		back := returning(client, held[0], held[1])
		assertBody(t, back.Get("/whoami").Body, idOf(user))
		assertBody(t, back.Get("/whoami").Body, idOf(user))
		assertBody(t, returning(client, held[0], "").Get("/whoami").Body, "")
	}
	if column := rememberColumn(t, client, user); textOf(column) != generation {
		t.Errorf("users.remember_token = %q, want only the generation", textOf(column))
	}

	// Logging out ends the laptop's token and keeps the phone's.
	laptop.Post("/logout", nil).AssertOK()
	assertBody(t, returning(client, laptopRemember, laptopDevice).Get("/whoami").Body, "")
	assertBody(t, returning(client, phoneRemember, phoneDevice).Get("/whoami").Body, idOf(user))
}

func TestAUserTheApplicationLoadedIsRememberedToo(t *testing.T) {
	client, user, _ := disabled(t)
	browser := client.NewBrowser()

	res := browser.Post("/social-login", url.Values{"user": {idOf(user)}}).AssertOK().
		AssertCookiePresent("remember_web").AssertCookiePresent("device")

	assertBody(t, returning(client, res.Cookie("remember_web").Value, res.Cookie("device").Value).Get("/whoami").Body, idOf(user))
}

// plainUsers hides ModelUsers' optional interfaces.
type plainUsers struct{ auth.Users[TwoFactorUser] }

func TestAnInnerProviderWithoutTwoFactorIsNamed(t *testing.T) {
	client := newTwoFactorApp(t)
	users := devicesessions.Users[TwoFactorUser]{Inner: plainUsers{auth.ModelUsers[TwoFactorUser]{}}}

	_, err := users.UpdateTwoFactor(client.Context(), &TwoFactorUser{ID: 1}, auth.TwoFactorUpdate{})
	if err == nil || !strings.Contains(err.Error(), "plainUsers") {
		t.Fatalf("UpdateTwoFactor = %v, want an error naming the provider", err)
	}
}
