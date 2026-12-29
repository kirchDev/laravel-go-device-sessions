package devicesessions_test

import (
	"net/url"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	devicesessions "github.com/kirchDev/laravel-go-device-sessions"
)

// newAPIApp builds an application whose API routes accept personal access
// tokens and the browser's session.
func newAPIApp(t testing.TB) *laraveltest.Client {
	t.Helper()

	options := appOptions[User]("id", nil)
	options.Middleware = func(m *laravel.Middleware, _ *config.Config) {
		m.Web.Append(devicesessions.Session[User]{})
		m.Tokens = true
		m.StatefulAPI = true
	}
	options.Migrations = append(options.Migrations, db.Migration{Name: "2026_01_01_000000_create_personal_access_tokens_table", Run: auth.CreateTokensTable})
	options.Routes.API = func(route *routing.Router, _ *config.Config) {
		route.Middleware(auth.Authenticate{}, devicesessions.Track{}).Get("/device", func(r *web.Request) *web.Response {
			return web.Text(auth.ID(r) + "@" + devicesessions.CurrentDeviceID(r))
		})
	}

	return startApp(t, options)
}

func TestARememberedBrowserComesBackThroughAStatefulAPIRoute(t *testing.T) {
	client := newAPIApp(t)
	user := makeUser(t, client, "test@example.com")
	remember, deviceID := login(t, client, user)

	assertBody(t, returning(client, remember, deviceID).Get("/api/device").AssertOK().Body, idOf(user)+"@"+deviceID)
	returning(client, remember, "").Get("/api/device").AssertStatus(401)
}

func TestTheStatefulAPISetsTheDeviceCookie(t *testing.T) {
	client := newAPIApp(t)
	user := makeUser(t, client, "test@example.com")
	client.Post("/login", url.Values{"email": {user.Email}, "password": {password}}).AssertOK()

	res := client.Get("/api/device").AssertOK().AssertCookiePresent("device")
	deviceID := res.Cookie("device").Value
	assertBody(t, res.Body, idOf(user)+"@"+deviceID)

	// The cookie is encrypted like every other, so the next request finds the
	// device again.
	assertBody(t, client.Get("/api/device").AssertCookieMissing("device").Body, idOf(user)+"@"+deviceID)
}

func TestAPersonalAccessTokenIsNoDevice(t *testing.T) {
	client := newAPIApp(t)
	user := makeUser(t, client, "test@example.com")
	token, err := auth.CreateToken(client.Context(), &user, "cli", auth.ExpiresIn(time.Hour))
	if err != nil {
		t.Fatal(err)
	}

	assertBody(t, client.NewBrowser().WithToken(token.PlainText()).Get("/api/device").AssertOK().Body, idOf(user)+"@")

	if n := count(t, client, "user_devices", nil); n != 0 {
		t.Errorf("devices = %d, want 0", n)
	}
}
