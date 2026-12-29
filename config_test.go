package devicesessions_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"

	devicesessions "github.com/kirchDev/laravel-go-device-sessions"
)

func TestTheDefaultsMirrorTheLaravelPackage(t *testing.T) {
	client := newApp(t, nil)

	cfg := devicesessions.From(client.Context()).Config()

	if cfg.Tables != (devicesessions.Tables{Users: "users", Devices: "user_devices", RememberTokens: "user_device_remember_tokens"}) || cfg.UserForeignKey != "user_id" {
		t.Errorf("tables = %+v, foreign key %q", cfg.Tables, cfg.UserForeignKey)
	}
	if cfg.Keys != (devicesessions.Keys{Primary: devicesessions.KeyID, User: devicesessions.KeyID}) {
		t.Errorf("keys = %+v", cfg.Keys)
	}
	want := devicesessions.Cookie{Name: "device", Lifetime: 525600 * time.Minute, Path: "/", SameSite: http.SameSiteLaxMode, HTTPOnly: true}
	if cfg.Cookie != want {
		t.Errorf("cookie = %+v, want %+v", cfg.Cookie, want)
	}
	if cfg.Cache != (devicesessions.Cache{KeyPrefix: "device_sessions", BootstrapTTL: time.Minute, LastSeenThrottle: time.Minute}) {
		t.Errorf("cache = %+v", cfg.Cache)
	}
	if cfg.RememberLifetime != 0 || !cfg.Events.Enabled || !cfg.Events.RevokeOtherDevicesOnOtherDeviceLogout || cfg.PruneRetentionDays != 180 {
		t.Errorf("config = %+v", cfg)
	}
	if cfg.DeviceNames == nil || cfg.OSFamilies == nil || cfg.IPMasker == nil || cfg.Cookies == nil || cfg.TokenHasher == nil || cfg.Resolver == nil {
		t.Errorf("a collaborator is missing: %+v", cfg)
	}
}

func TestTheEnvironmentConfiguresThePackage(t *testing.T) {
	client := newApp(t, nil, laraveltest.Env(map[string]string{
		"DEVICE_SESSIONS_COOKIE_NAME":              "browser",
		"DEVICE_SESSIONS_COOKIE_LIFETIME":          "60",
		"DEVICE_SESSIONS_COOKIE_PATH":              "/app",
		"DEVICE_SESSIONS_COOKIE_SAME_SITE":         "Strict",
		"DEVICE_SESSIONS_COOKIE_SECURE":            "true",
		"DEVICE_SESSIONS_COOKIE_HTTP_ONLY":         "false",
		"DEVICE_SESSIONS_CACHE_KEY_PREFIX":         "devices",
		"DEVICE_SESSIONS_CACHE_BOOTSTRAP_TTL":      "30",
		"DEVICE_SESSIONS_CACHE_LAST_SEEN_THROTTLE": "300",
		"DEVICE_SESSIONS_PRUNE_RETENTION_DAYS":     "7",
	}))

	cfg := devicesessions.From(client.Context()).Config()

	want := devicesessions.Cookie{Name: "browser", Lifetime: time.Hour, Path: "/app", SameSite: http.SameSiteStrictMode, Secure: true}
	if cfg.Cookie != want {
		t.Errorf("cookie = %+v, want %+v", cfg.Cookie, want)
	}
	if cfg.Cache.KeyPrefix != "devices" || cfg.Cache.BootstrapTTL != 30*time.Second || cfg.Cache.LastSeenThrottle != 5*time.Minute || cfg.PruneRetentionDays != 7 {
		t.Errorf("config = %+v", cfg)
	}
}

func TestConfigureFunctionsOverrideTheEnvironment(t *testing.T) {
	masker := keepIP{}
	client := newApp(t, []func(*devicesessions.Config){func(cfg *devicesessions.Config) {
		cfg.Cookie.Name = "from_code"
		cfg.IPMasker = masker
	}}, laraveltest.Env(map[string]string{"DEVICE_SESSIONS_COOKIE_NAME": "from_env"}))
	user := makeUser(t, client, "test@example.com")

	cfg := devicesessions.From(client.Context()).Config()
	if cfg.Cookie.Name != "from_code" {
		t.Errorf("cookie name = %q, want from_code", cfg.Cookie.Name)
	}
	// The default cookie factory follows the final cookie settings.
	if c := cfg.Cookies.Make("1"); c.Name != "from_code" {
		t.Errorf("cookie factory name = %q, want from_code", c.Name)
	}
	if d := resolve(t, client, idOf(user), devicesessions.Visit{IP: clientIP}); d.IPAddress == nil || *d.IPAddress != clientIP {
		t.Errorf("ip_address = %v, want the custom masker's %s", d.IPAddress, clientIP)
	}
}

type keepIP struct{}

func (keepIP) Mask(ip string) string { return ip }

func TestTheCookieNameFollowsTheSettings(t *testing.T) {
	client := newApp(t, nil, laraveltest.Env(map[string]string{"DEVICE_SESSIONS_COOKIE_NAME": "browser"}))
	user := makeUser(t, client, "test@example.com")

	res := client.ActingAs(&user).Get("/tracked").AssertCookieMissing("device").AssertCookiePresent("browser")

	client.ActingAs(&user).WithCookie("browser", res.Body).Get("/tracked").AssertCookieMissing("browser")
}

// start builds the application the way bootstrap/app.go does and returns its
// startup error.
func start(env map[string]string, configure ...func(cfg *devicesessions.Config)) error {
	_, err := laravel.New(laravel.Options{
		Env:      config.NewEnv(env),
		Drivers:  []db.Driver{sqlite.Driver},
		Packages: []laravel.Package{devicesessions.New[User](configure...)},
	})

	return err
}

func TestTheApplicationStartsWithTheDefaults(t *testing.T) {
	if err := start(map[string]string{"DATABASE_URL": "sqlite::memory:"}); err != nil {
		t.Fatal(err)
	}
}

func TestInvalidSettingsStopTheApplication(t *testing.T) {
	tests := map[string]struct {
		env       map[string]string
		configure func(cfg *devicesessions.Config)
		want      string
	}{
		"key type":            {env: map[string]string{"DEVICE_SESSIONS_PRIMARY_KEY_TYPE": "serial"}, want: "DEVICE_SESSIONS_PRIMARY_KEY_TYPE"},
		"negative lifetime":   {env: map[string]string{"DEVICE_SESSIONS_REMEMBER_LIFETIME": "-5"}, want: "DEVICE_SESSIONS_REMEMBER_LIFETIME"},
		"same site":           {env: map[string]string{"DEVICE_SESSIONS_COOKIE_SAME_SITE": "sometimes"}, want: "DEVICE_SESSIONS_COOKIE_SAME_SITE"},
		"same site none":      {env: map[string]string{"DEVICE_SESSIONS_COOKIE_SAME_SITE": "none"}, want: "Secure"},
		"table name":          {env: map[string]string{"DEVICE_SESSIONS_TABLE_DEVICES": "user devices"}, want: "Tables.Devices"},
		"shared table":        {env: map[string]string{"DEVICE_SESSIONS_TABLE_REMEMBER_TOKENS": "user_devices"}, want: "a name of its own"},
		"foreign key":         {env: map[string]string{"DEVICE_SESSIONS_USER_FOREIGN_KEY": "user-id"}, want: "UserForeignKey"},
		"cookie name":         {env: map[string]string{"DEVICE_SESSIONS_COOKIE_NAME": "device id"}, want: "Cookie.Name"},
		"cookie lifetime":     {env: map[string]string{"DEVICE_SESSIONS_COOKIE_LIFETIME": "0"}, want: "Cookie.Lifetime"},
		"retention":           {env: map[string]string{"DEVICE_SESSIONS_PRUNE_RETENTION_DAYS": "0"}, want: "PruneRetentionDays"},
		"configured key type": {configure: func(cfg *devicesessions.Config) { cfg.Keys.User = "bigint" }, want: "Keys.User"},
		"negative throttle":   {configure: func(cfg *devicesessions.Config) { cfg.Cache.LastSeenThrottle = -time.Second }, want: "negative"},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			env := map[string]string{"DATABASE_URL": "sqlite::memory:"}
			for k, v := range test.env {
				env[k] = v
			}
			var configure []func(cfg *devicesessions.Config)
			if test.configure != nil {
				configure = append(configure, test.configure)
			}

			err := start(env, configure...)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("New = %v, want an error naming %s", err, test.want)
			}
		})
	}
}

func TestRegisteringTwiceReadsTheSettingsAgain(t *testing.T) {
	sessions := devicesessions.New[User]()
	for _, name := range []string{"first", "second"} {
		_, err := laravel.New(laravel.Options{
			Env:      config.NewEnv(map[string]string{"DATABASE_URL": "sqlite::memory:", "DEVICE_SESSIONS_COOKIE_NAME": name}),
			Drivers:  []db.Driver{sqlite.Driver},
			Packages: []laravel.Package{sessions},
		})
		if err != nil {
			t.Fatal(err)
		}
		if got := sessions.Config().Cookie.Name; got != name {
			t.Fatalf("cookie name = %q, want %q", got, name)
		}
	}
}
