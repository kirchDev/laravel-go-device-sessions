package devicesessions

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"go.laravel.com/config"
)

// KeyType is the column type of a primary or foreign key: an auto-increment
// integer, a UUID, or a ULID.
type KeyType string

const (
	// KeyID is an unsigned big integer, auto-incremented on a primary key.
	KeyID KeyType = "id"
	// KeyUUID is a UUID, generated time-ordered (version 7) on insert.
	KeyUUID KeyType = "uuid"
	// KeyULID is a ULID, generated on insert.
	KeyULID KeyType = "ulid"
)

// Config is the package's settings. [DeviceSessions.Register] reads every
// setting from the environment, then runs the functions passed to [New].
//
// Tables, UserForeignKey and Keys shape the schema: set them before the
// migrations run, because the migrations write them into the tables.
type Config struct {
	// Tables names the tables the package reads and writes.
	Tables Tables
	// UserForeignKey is the devices table's column that holds the owning
	// user's ID. DEVICE_SESSIONS_USER_FOREIGN_KEY sets it, user_id by
	// default.
	UserForeignKey string
	// Keys are the key types of the package's tables and of the users table.
	Keys Keys
	// Cookie is the long-lived cookie that binds a browser to its device row.
	Cookie Cookie
	// Cache configures the store and timings of the two cached values: the
	// device a session resolved before its cookie arrived, and the last-seen
	// throttle.
	Cache Cache
	// RememberLifetime is how long a remember token stays valid after it is
	// issued. DEVICE_SESSIONS_REMEMBER_LIFETIME sets it in minutes. Zero, the
	// default, means a token never expires: only revoking its device or a new
	// login on that device ends it.
	RememberLifetime time.Duration
	// Events configures the listeners that revoke a user's other devices.
	Events Events
	// PruneRetentionDays is how many days device-sessions:prune keeps a
	// revoked device before it deletes it. DEVICE_SESSIONS_PRUNE_RETENTION_DAYS
	// sets it, 180 by default.
	PruneRetentionDays int

	// DeviceNames builds a new device's default name from its user agent.
	// Nil uses [DefaultDeviceNames].
	DeviceNames DeviceNameResolver
	// OSFamilies classifies a user agent's operating system. Nil uses
	// [DefaultOSFamilies].
	OSFamilies OSFamilyDetector
	// IPMasker reduces an IP address before it is stored. Nil uses
	// [DefaultIPMasker].
	IPMasker IPMasker
	// Cookies builds the device cookie. Nil uses a [CookieBuilder] of Cookie.
	Cookies DeviceCookieFactory
	// TokenHasher hashes remember tokens for storage and lookup. Nil uses
	// [SHA256TokenHasher].
	TokenHasher RememberTokenHasher
	// Resolver finds or creates the device of a visit. Nil uses
	// [DefaultResolver].
	Resolver DeviceResolver
}

// Tables names the package's tables and the users table its devices belong to.
type Tables struct {
	// Users is the table the devices' foreign key references.
	// DEVICE_SESSIONS_TABLE_USERS sets it, users by default.
	Users string
	// Devices holds one row per browser. DEVICE_SESSIONS_TABLE_DEVICES sets
	// it, user_devices by default.
	Devices string
	// RememberTokens holds the hashed remember tokens of each device.
	// DEVICE_SESSIONS_TABLE_REMEMBER_TOKENS sets it, user_device_remember_tokens
	// by default.
	RememberTokens string
}

// Keys are the key types of the package's tables and of the users table.
type Keys struct {
	// Primary is the key type of the devices and remember-token tables.
	// DEVICE_SESSIONS_PRIMARY_KEY_TYPE sets it, id by default.
	Primary KeyType
	// User must match the users table's key type, so the foreign key lines
	// up. DEVICE_SESSIONS_USER_KEY_TYPE sets it, id by default.
	User KeyType
}

// Cookie configures the device cookie.
type Cookie struct {
	// Name is the cookie's name. DEVICE_SESSIONS_COOKIE_NAME sets it, device
	// by default.
	Name string
	// Lifetime is how long the browser keeps the cookie.
	// DEVICE_SESSIONS_COOKIE_LIFETIME sets it in minutes, a year by default.
	Lifetime time.Duration
	// Path is the cookie's path. DEVICE_SESSIONS_COOKIE_PATH sets it, / by
	// default.
	Path string
	// SameSite is the cookie's SameSite attribute.
	// DEVICE_SESSIONS_COOKIE_SAME_SITE sets it to lax, strict or none, lax by
	// default.
	SameSite http.SameSite
	// Secure always marks the cookie Secure. Off, the default, the cookie
	// follows the session cookie's policy (SESSION_SECURE_COOKIE), which marks
	// it Secure on HTTPS requests. DEVICE_SESSIONS_COOKIE_SECURE sets it.
	Secure bool
	// HTTPOnly hides the cookie from JavaScript.
	// DEVICE_SESSIONS_COOKIE_HTTP_ONLY sets it, on by default.
	HTTPOnly bool
}

// Cache configures the package's cache entries.
type Cache struct {
	// Store names the cache store, such as redis. Empty, the default, uses the
	// application's default store (CACHE_STORE). DEVICE_SESSIONS_CACHE_STORE
	// sets it.
	Store string
	// KeyPrefix starts every cache key the package writes.
	// DEVICE_SESSIONS_CACHE_KEY_PREFIX sets it, device_sessions by default.
	KeyPrefix string
	// BootstrapTTL is how long the device a session resolved stays cached
	// for that session, which bridges the requests before the device cookie
	// comes back, such as a login and its two-factor challenge.
	// DEVICE_SESSIONS_CACHE_BOOTSTRAP_TTL sets it in seconds, 60 by default.
	BootstrapTTL time.Duration
	// LastSeenThrottle is the least time between two writes of a device's
	// last-seen timestamps. DEVICE_SESSIONS_CACHE_LAST_SEEN_THROTTLE sets it
	// in seconds, 60 by default.
	LastSeenThrottle time.Duration
}

// Events configures the listeners that revoke devices. The listeners that bind
// a login to its device always run.
type Events struct {
	// Enabled turns these listeners on. DEVICE_SESSIONS_EVENTS_ENABLED sets
	// it, on by default.
	Enabled bool
	// RevokeOtherDevicesOnOtherDeviceLogout revokes every other device of the
	// user when auth logs the user out on their other devices: at
	// auth.LogoutOtherDevices, at auth.UpdatePassword, and when the user turns
	// two-factor authentication on or off.
	// DEVICE_SESSIONS_REVOKE_OTHER_DEVICES_ON_OTHER_DEVICE_LOGOUT sets it, on
	// by default.
	RevokeOtherDevicesOnOtherDeviceLogout bool
}

// readConfig reads the settings from env, with the defaults where a
// variable is unset.
func readConfig(env *config.Env) Config {
	return Config{
		Tables: Tables{
			Users:          env.String("DEVICE_SESSIONS_TABLE_USERS", "users"),
			Devices:        env.String("DEVICE_SESSIONS_TABLE_DEVICES", "user_devices"),
			RememberTokens: env.String("DEVICE_SESSIONS_TABLE_REMEMBER_TOKENS", "user_device_remember_tokens"),
		},
		UserForeignKey: env.String("DEVICE_SESSIONS_USER_FOREIGN_KEY", "user_id"),
		Keys: Keys{
			Primary: env.Value("DEVICE_SESSIONS_PRIMARY_KEY_TYPE", KeyID, parseKeyType),
			User:    env.Value("DEVICE_SESSIONS_USER_KEY_TYPE", KeyID, parseKeyType),
		},
		Cookie: Cookie{
			Name:     env.String("DEVICE_SESSIONS_COOKIE_NAME", "device"),
			Lifetime: env.Value("DEVICE_SESSIONS_COOKIE_LIFETIME", 365*24*time.Hour, parseUnits(time.Minute)),
			Path:     env.String("DEVICE_SESSIONS_COOKIE_PATH", "/"),
			SameSite: env.Value("DEVICE_SESSIONS_COOKIE_SAME_SITE", http.SameSiteLaxMode, parseSameSite),
			Secure:   env.Bool("DEVICE_SESSIONS_COOKIE_SECURE", false),
			HTTPOnly: env.Bool("DEVICE_SESSIONS_COOKIE_HTTP_ONLY", true),
		},
		Cache: Cache{
			Store:            env.String("DEVICE_SESSIONS_CACHE_STORE", ""),
			KeyPrefix:        env.String("DEVICE_SESSIONS_CACHE_KEY_PREFIX", "device_sessions"),
			BootstrapTTL:     env.Value("DEVICE_SESSIONS_CACHE_BOOTSTRAP_TTL", time.Minute, parseUnits(time.Second)),
			LastSeenThrottle: env.Value("DEVICE_SESSIONS_CACHE_LAST_SEEN_THROTTLE", time.Minute, parseUnits(time.Second)),
		},
		RememberLifetime: env.Value("DEVICE_SESSIONS_REMEMBER_LIFETIME", 0, parseUnits(time.Minute)),
		Events: Events{
			Enabled:                               env.Bool("DEVICE_SESSIONS_EVENTS_ENABLED", true),
			RevokeOtherDevicesOnOtherDeviceLogout: env.Bool("DEVICE_SESSIONS_REVOKE_OTHER_DEVICES_ON_OTHER_DEVICE_LOGOUT", true),
		},
		PruneRetentionDays: env.Int("DEVICE_SESSIONS_PRUNE_RETENTION_DAYS", 180),
	}
}

func parseKeyType(value string) (KeyType, error) {
	switch key := KeyType(strings.ToLower(strings.TrimSpace(value))); key {
	case KeyID, KeyUUID, KeyULID:
		return key, nil
	}

	return "", errors.New("isn't id, uuid, or ulid")
}

// parseUnits parses a whole, non-negative number of unit.
func parseUnits(unit time.Duration) func(string) (time.Duration, error) {
	return func(value string) (time.Duration, error) {
		n, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil || n < 0 {
			return 0, errors.New("isn't a whole number of zero or more")
		}

		return time.Duration(n) * unit, nil
	}
}

func parseSameSite(value string) (http.SameSite, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "lax":
		return http.SameSiteLaxMode, nil
	case "strict":
		return http.SameSiteStrictMode, nil
	case "none":
		return http.SameSiteNoneMode, nil
	}

	return 0, errors.New("isn't lax, strict, or none")
}

// identifier is a table or column name the package can quote on every
// database without escaping.
var identifier = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,62}$`)

// cookieName is a cookie name browsers and net/http accept as is.
var cookieName = regexp.MustCompile("^[!#$%&'*+\\-.^_`|~0-9A-Za-z]+$")

// validate reports the first setting the package cannot work with. The
// application refuses to start with it, so a typo fails the deploy instead
// of the first login.
func (cfg *Config) validate() error {
	names := []struct{ setting, value string }{
		{"Tables.Users (DEVICE_SESSIONS_TABLE_USERS)", cfg.Tables.Users},
		{"Tables.Devices (DEVICE_SESSIONS_TABLE_DEVICES)", cfg.Tables.Devices},
		{"Tables.RememberTokens (DEVICE_SESSIONS_TABLE_REMEMBER_TOKENS)", cfg.Tables.RememberTokens},
		{"UserForeignKey (DEVICE_SESSIONS_USER_FOREIGN_KEY)", cfg.UserForeignKey},
	}
	for _, name := range names {
		if !identifier.MatchString(name.value) {
			return fmt.Errorf("devicesessions: %s is %q, but it must be a table or column name of letters, digits and underscores", name.setting, name.value)
		}
	}
	if cfg.Tables.Devices == cfg.Tables.RememberTokens || cfg.Tables.Devices == cfg.Tables.Users || cfg.Tables.RememberTokens == cfg.Tables.Users {
		return fmt.Errorf("devicesessions: Tables names %q, %q and %q, but each table needs a name of its own", cfg.Tables.Users, cfg.Tables.Devices, cfg.Tables.RememberTokens)
	}
	for _, key := range []struct {
		setting string
		value   KeyType
	}{{"Keys.Primary (DEVICE_SESSIONS_PRIMARY_KEY_TYPE)", cfg.Keys.Primary}, {"Keys.User (DEVICE_SESSIONS_USER_KEY_TYPE)", cfg.Keys.User}} {
		if _, err := parseKeyType(string(key.value)); err != nil {
			return fmt.Errorf("devicesessions: %s is %q, but it must be id, uuid, or ulid", key.setting, key.value)
		}
	}
	if !cookieName.MatchString(cfg.Cookie.Name) {
		return fmt.Errorf("devicesessions: Cookie.Name (DEVICE_SESSIONS_COOKIE_NAME) is %q, but a cookie name needs letters, digits or !#$%%&'*+-.^_`|~ and nothing else", cfg.Cookie.Name)
	}
	if cfg.Cookie.Lifetime <= 0 {
		return errors.New("devicesessions: Cookie.Lifetime (DEVICE_SESSIONS_COOKIE_LIFETIME) must be positive, or the device cookie ends with the browser session")
	}
	if cfg.Cookie.SameSite == http.SameSiteNoneMode && !cfg.Cookie.Secure {
		return errors.New("devicesessions: Cookie.SameSite (DEVICE_SESSIONS_COOKIE_SAME_SITE) is none, which browsers accept only on a Secure cookie: set DEVICE_SESSIONS_COOKIE_SECURE=true")
	}
	if cfg.Cache.BootstrapTTL < 0 || cfg.Cache.LastSeenThrottle < 0 || cfg.RememberLifetime < 0 {
		return errors.New("devicesessions: Cache.BootstrapTTL, Cache.LastSeenThrottle and RememberLifetime can't be negative")
	}
	if cfg.PruneRetentionDays < 1 {
		return fmt.Errorf("devicesessions: PruneRetentionDays (DEVICE_SESSIONS_PRUNE_RETENTION_DAYS) is %d, but device-sessions:prune keeps a revoked device for at least a day", cfg.PruneRetentionDays)
	}

	return nil
}
