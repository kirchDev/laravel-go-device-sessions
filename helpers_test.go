package devicesessions_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/hash"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/schema"
	"go.laravel.com/web"

	devicesessions "github.com/kirchDev/laravel-go-device-sessions"
)

const (
	chromeOnWindows = "Mozilla/5.0 (Windows NT 10.0; Win64) Chrome/120.0"
	clientIP        = "203.0.113.55"
	password        = "password"
)

// User is the application's user, on a stock users table that still carries
// the remember_token column the package stops using.
type User struct {
	ID            int64      `json:"id"`
	Name          string     `json:"name"`
	Email         string     `json:"email"`
	Password      string     `json:"-"`
	RememberToken *string    `json:"-"`
	LastSeenAt    *time.Time `json:"last_seen_at"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

func (u User) AuthIdentifier() string    { return formatID(u.ID) }
func (u User) AuthPassword() string      { return u.Password }
func (u User) AuthRememberToken() string { return textOf(u.RememberToken) }

func textOf(value *string) string {
	if value == nil {
		return ""
	}

	return *value
}

// usersTable creates the host application's users table, keyed by keyType.
func usersTable(keyType string) db.Migration {
	return db.Migration{Name: "0001_01_01_000000_create_users_table", Run: func(ctx context.Context) error {
		return schema.Create(ctx, "users", func(table *schema.Blueprint) {
			switch keyType {
			case "uuid":
				table.UUID("id").Primary()
			case "ulid":
				table.ULID("id").Primary()
			default:
				table.ID()
			}
			table.String("name")
			table.String("email").Unique()
			table.String("password")
			table.RememberToken()
			table.Text("two_factor").Nullable()
			table.Timestamp("last_seen_at").Nullable()
			table.Timestamps()
		})
	}}
}

// UUIDUser and ULIDUser are users on a users table keyed by a UUID or ULID.
type UUIDUser struct {
	ID            string
	Name          string
	Email         string
	Password      string
	RememberToken *string
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

func (UUIDUser) TableName() string           { return "users" }
func (u UUIDUser) AuthIdentifier() string    { return u.ID }
func (u UUIDUser) AuthPassword() string      { return u.Password }
func (u UUIDUser) AuthRememberToken() string { return textOf(u.RememberToken) }

type ULIDUser struct {
	ID            string
	Name          string
	Email         string
	Password      string
	RememberToken *string
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

func (ULIDUser) TableName() string           { return "users" }
func (u ULIDUser) AuthIdentifier() string    { return u.ID }
func (u ULIDUser) AuthPassword() string      { return u.Password }
func (u ULIDUser) AuthRememberToken() string { return textOf(u.RememberToken) }

// newApp builds an application with the package installed, a users table,
// auth.Session for User and the routes the tests drive. Each configure
// function changes the package's settings.
func newApp(t testing.TB, configure []func(cfg *devicesessions.Config), with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()

	return newKeyedApp[User](t, "id", configure, with...)
}

// newKeyedApp builds the application for a user type whose table, and the
// package's own tables, are keyed by keyType.
func newKeyedApp[U auth.Authenticatable](t testing.TB, keyType string, configure []func(cfg *devicesessions.Config), with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()

	return startApp(t, appOptions[U](keyType, configure), with...)
}

// appOptions returns newKeyedApp's application, for a test to change before it
// calls startApp. A laraveltest.Option is too late for a route or migration:
// RefreshDatabase migrates an application built without it.
func appOptions[U auth.Authenticatable](keyType string, configure []func(cfg *devicesessions.Config)) laravel.Options {
	if keyType != "id" {
		configure = append([]func(cfg *devicesessions.Config){func(cfg *devicesessions.Config) {
			cfg.Keys.Primary = devicesessions.KeyType(keyType)
			cfg.Keys.User = devicesessions.KeyType(keyType)
		}}, configure...)
	}

	return laravel.Options{
		Drivers:    []db.Driver{sqlite.Driver},
		Packages:   []laravel.Package{devicesessions.New[U](configure...)},
		Users:      []laravel.UserProvider{laravel.Users[U](devicesessions.Users[U]{})},
		Migrations: []db.Migration{usersTable(keyType)},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Web.Append(auth.Session[U]{})
		},
		Routes: laravel.Routes{Web: routes[U]},
	}
}

func startApp(t testing.TB, options laravel.Options, with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()

	return laraveltest.New(t, options, append([]laraveltest.Option{
		laraveltest.Env(map[string]string{"DATABASE_URL": "sqlite::memory:"}),
		laraveltest.RefreshDatabase,
	}, with...)...)
}

func routes[U auth.Authenticatable](route *routing.Router, _ *config.Config) {
	route.Post("/login", func(r *web.Request) *web.Response {
		if err := auth.Attempt(r, r.FormValue("email"), r.FormValue("password"), r.FormValue("remember") == "1"); err != nil {
			return web.Fail(err)
		}

		return web.Text("logged in")
	})
	route.Post("/logout", func(r *web.Request) *web.Response {
		if err := auth.Logout(r); err != nil {
			return web.Fail(err)
		}

		return web.Text("logged out")
	})
	route.Get("/whoami", func(r *web.Request) *web.Response {
		return web.Text(auth.ID(r))
	})
	route.Post("/challenge", func(r *web.Request) *web.Response {
		device, err := devicesessions.BindDevice(r, r.FormValue("user"))
		if err != nil {
			return web.Fail(err)
		}

		return web.Text(device.ID)
	})
	route.Post("/logout-here", func(r *web.Request) *web.Response {
		if err := auth.LogoutCurrentDevice(r); err != nil {
			return web.Fail(err)
		}

		return web.Text("logged out here")
	})
	route.Post("/rename-me", func(r *web.Request) *web.Response {
		user, ok := any(r.User[U]()).(*User)
		if !ok || user == nil {
			return web.Text("guest")
		}
		// Saves the whole user, the way an application's profile form might.
		user.Name = r.FormValue("name")
		if _, err := db.Table("users").WhereEq("id", user.ID).Update(r, db.Values{
			"name":           user.Name,
			"remember_token": user.RememberToken,
		}); err != nil {
			return web.Fail(err)
		}

		return web.Text("saved")
	})
	route.Post("/untracked-logout-others", func(r *web.Request) *web.Response {
		if err := auth.LogoutOtherDevices(r, r.FormValue("password")); err != nil {
			return web.Fail(err)
		}

		return web.Text("others logged out")
	})
	route.Middleware(devicesessions.Track{}).Get("/tracked", func(r *web.Request) *web.Response {
		return web.Text(devicesessions.CurrentDeviceID(r))
	})
	route.Middleware(auth.Authenticate{}, devicesessions.Track{}).Group(func(route *routing.Router) {
		route.Get("/devices", func(r *web.Request) *web.Response {
			devices, err := devicesessions.From(r).List(r, auth.ID(r))
			if err != nil {
				return web.Fail(err)
			}

			return web.JSON(map[string]any{"current": devicesessions.CurrentDeviceID(r), "devices": devices})
		})
		route.Get("/devices/{id}", func(r *web.Request) *web.Response {
			device, err := devicesessions.From(r).Device(r, auth.ID(r), r.PathValue("id"))
			if err != nil {
				return web.Fail(err)
			}

			return web.JSON(device)
		})
		route.Post("/logout-others", func(r *web.Request) *web.Response {
			if err := auth.LogoutOtherDevices(r, r.FormValue("password")); err != nil {
				return web.Fail(err)
			}

			return web.Text("others logged out")
		})
	})
}

// makeUser creates a user whose password is "password".
func makeUser(t testing.TB, client *laraveltest.Client, email string) User {
	t.Helper()
	ctx := client.Context()
	hashed, err := hash.Make(ctx, password)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	id, err := db.Table("users").InsertGetID(ctx, db.Values{"name": "Test", "email": email, "password": hashed, "created_at": now, "updated_at": now})
	if err != nil {
		t.Fatal(err)
	}

	return User{ID: id, Name: "Test", Email: email, Password: hashed}
}

func idOf(user User) string {
	return formatID(user.ID)
}

func formatID(id int64) string {
	return strconv.FormatInt(id, 10)
}

// login logs the user in with "remember me" on the browser and returns the
// remember cookie's value and the device cookie's, which is "" when the
// browser already carried the right one.
func login(t testing.TB, browser *laraveltest.Client, user User) (remember, device string) {
	t.Helper()
	res := browser.WithHeader("User-Agent", chromeOnWindows).WithIP(clientIP).
		Post("/login", url.Values{"email": {user.Email}, "password": {password}, "remember": {"1"}}).
		AssertOK().
		AssertCookiePresent("remember_web")
	if c := res.Cookie("device"); c != nil {
		device = c.Value
	}

	return res.Cookie("remember_web").Value, device
}

// returning is a browser without a session that carries only the given
// remember and device cookies.
func returning(client *laraveltest.Client, remember, device string) *laraveltest.Client {
	browser := client.NewBrowser().WithHeader("User-Agent", chromeOnWindows).WithIP(clientIP)
	if remember != "" {
		browser = browser.WithCookie("remember_web", remember)
	}
	if device != "" {
		browser = browser.WithCookie("device", device)
	}

	return browser
}

// makeDevice inserts an active device of the user with one remember token,
// whose hash is that of name.
func makeDevice(t testing.TB, client *laraveltest.Client, user User, name string) string {
	t.Helper()
	ctx := client.Context()
	now := time.Now().UTC()
	id, err := db.Table("user_devices").InsertGetID(ctx, db.Values{
		"user_id": user.ID, "type": "web", "os_family": "unknown", "name": name, "created_at": now, "updated_at": now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Table("user_device_remember_tokens").Insert(ctx, db.Values{
		"user_device_id": id, "token_hash": devicesessions.SHA256TokenHasher{}.Hash(name), "created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatal(err)
	}

	return formatID(id)
}

// device loads a device row by ID, revoked or not.
func device(t testing.TB, client *laraveltest.Client, userID, deviceID string) devicesessions.Device {
	t.Helper()
	devices, err := devicesessions.From(client.Context()).Devices(client.Context(), userID)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range devices {
		if d.ID == deviceID {
			return d
		}
	}
	t.Fatalf("no device %s of user %s in %+v", deviceID, userID, devices)

	return devicesessions.Device{}
}

func count(t testing.TB, client *laraveltest.Client, table string, where func(q *db.Query) *db.Query) int {
	t.Helper()
	q := db.Table(table)
	if where != nil {
		q = where(q)
	}
	n, err := q.Count(client.Context())
	if err != nil {
		t.Fatal(err)
	}

	return n
}

// rememberedToken returns the token a remember cookie's value holds.
func rememberedToken(t testing.TB, value string) string {
	t.Helper()
	var remembered struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal([]byte(value), &remembered); err != nil || remembered.Token == "" {
		t.Fatalf("remember cookie %q holds no token: %v", value, err)
	}

	return remembered.Token
}

// rememberColumn returns the users table's remember_token of the user.
func rememberColumn(t testing.TB, client *laraveltest.Client, user User) *string {
	t.Helper()
	values, err := db.Table("users").WhereEq("id", user.ID).Pluck[*string](client.Context(), "remember_token")
	if err != nil || len(values) != 1 {
		t.Fatalf("remember_token of user %d: %v, %v", user.ID, values, err)
	}

	return values[0]
}

func asError[E error](err error, target *E) bool {
	return errors.As(err, target)
}
