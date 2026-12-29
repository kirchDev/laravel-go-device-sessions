// Package devicesessions binds remember-me logins to the browser they were
// issued to, and keeps a row per device that an application can list, rename
// and revoke.
//
// Install the package in bootstrap/app.go, wrap the application's users in
// [Users], and attach [Track] to the authenticated routes:
//
//	Packages: []laravel.Package{devicesessions.New[models.User]()},
//	Users:    []laravel.UserProvider{laravel.Users[models.User](devicesessions.Users[models.User]{})},
//
// Every remember-me login then gets a device row and a token of its own,
// hashed, which only the browser carrying that device's cookie can use.
package devicesessions

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/cache"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/event"

	"github.com/kirchDev/laravel-go-device-sessions/migrations"
)

// DeviceSessions is the package and its service. Install it with
// laravel.Options.Packages, and reach it from a request, job or command with
// [From].
type DeviceSessions struct {
	configure []func(cfg *Config)
	listeners func(cfg Config) []laravel.Listener
	cfg       Config
}

// New returns the package for the application's user type U, the type its
// auth.Session has, whose authentication events the package listens to. Each
// configure function changes the settings that the package read from the
// environment:
//
//	devicesessions.New[models.User](func(cfg *devicesessions.Config) {
//		cfg.IPMasker = strictMasker{}
//	})
func New[U auth.Authenticatable](configure ...func(cfg *Config)) *DeviceSessions {
	return &DeviceSessions{configure: configure, listeners: listenersFor[U]}
}

// From returns the DeviceSessions that ctx's application installed. It panics
// if the application didn't list the package in its options.
func From(ctx context.Context) *DeviceSessions {
	return laravel.ServicesOf[*DeviceSessions](ctx)
}

// Register installs the package: its settings, migrations, the prune command,
// the [Bind] middleware at the end of the web group, and the listeners for
// auth's events.
func (s *DeviceSessions) Register(app *laravel.Registrar) error {
	cfg := readConfig(app.Env())
	for _, change := range s.configure {
		change(&cfg)
	}
	cfg.fillCollaborators()
	if err := cfg.validate(); err != nil {
		return err
	}
	s.cfg = cfg

	app.Services(s)
	app.Migrations(migrations.For(cfg.schema())...)
	app.Commands(&Prune{sessions: s})
	app.Middleware(func(m *laravel.Middleware) {
		m.Web.Append(Bind{})
	})
	app.Listeners(s.listeners(cfg)...)

	return nil
}

// Config returns the settings the package registered with.
func (s *DeviceSessions) Config() Config {
	return s.cfg
}

func (cfg *Config) fillCollaborators() {
	if cfg.DeviceNames == nil {
		cfg.DeviceNames = DefaultDeviceNames{}
	}
	if cfg.OSFamilies == nil {
		cfg.OSFamilies = DefaultOSFamilies{}
	}
	if cfg.IPMasker == nil {
		cfg.IPMasker = DefaultIPMasker{}
	}
	if cfg.Cookies == nil {
		cfg.Cookies = CookieBuilder{Cookie: cfg.Cookie}
	}
	if cfg.TokenHasher == nil {
		cfg.TokenHasher = SHA256TokenHasher{}
	}
	if cfg.Resolver == nil {
		cfg.Resolver = DefaultResolver{}
	}
}

func (cfg *Config) schema() migrations.Schema {
	return migrations.Schema{
		UsersTable:          cfg.Tables.Users,
		DevicesTable:        cfg.Tables.Devices,
		RememberTokensTable: cfg.Tables.RememberTokens,
		UserForeignKey:      cfg.UserForeignKey,
		PrimaryKey:          string(cfg.Keys.Primary),
		UserKey:             string(cfg.Keys.User),
	}
}

// Devices returns every device of the user, revoked ones included, oldest
// first.
func (s *DeviceSessions) Devices(ctx context.Context, userID string) ([]Device, error) {
	user, err := s.userKey(userID)
	if err != nil {
		return nil, err
	}

	query := s.deviceQuery().WhereEq(s.cfg.UserForeignKey, user).OrderBy("created_at").OrderBy("id")

	return query.Get[Device](ctx)
}

// List returns the user's active devices, the most recently seen first.
// Deciding how to present them, such as flagging the current one, is left to
// the application.
func (s *DeviceSessions) List(ctx context.Context, userID string) ([]Device, error) {
	user, err := s.userKey(userID)
	if err != nil {
		return nil, err
	}

	// A device that was never touched has no last-seen time and sorts after
	// every one that was, on each database.
	return s.deviceQuery().
		WhereEq(s.cfg.UserForeignKey, user).
		WhereNull("revoked_at").
		OrderByRaw("case when last_seen_at is null then 1 else 0 end").
		OrderByDesc("last_seen_at").
		OrderByDesc("created_at").
		Get[Device](ctx)
}

// Device returns the user's active device with the given ID, or a
// [DeviceNotFound] error, which answers 404, when the user has none.
func (s *DeviceSessions) Device(ctx context.Context, userID, deviceID string) (Device, error) {
	device, err := s.activeDevice(ctx, userID, deviceID, false)
	if err != nil {
		return Device{}, err
	}
	if device == nil {
		return Device{}, DeviceNotFound{ID: deviceID}
	}

	return *device, nil
}

// CurrentDevice returns the user's active device that ctx's request runs on,
// as [CurrentDeviceID] identifies it, or nil when there is none.
func (s *DeviceSessions) CurrentDevice(ctx context.Context, userID string) (*Device, error) {
	deviceID := CurrentDeviceID(ctx)
	if deviceID == "" {
		return nil, nil
	}

	return s.activeDevice(ctx, userID, deviceID, false)
}

// Rename renames the user's active device, trimming the name. It returns nil
// when the user has no such device, which is the ownership check a route
// parameter alone would skip.
func (s *DeviceSessions) Rename(ctx context.Context, userID, deviceID, name string) (*Device, error) {
	device, err := s.activeDevice(ctx, userID, deviceID, false)
	if err != nil || device == nil {
		return nil, err
	}
	if _, err := s.devices().WhereEq("id", s.deviceKeyOf(device.ID)).Update(ctx, db.Values{
		"name":       strings.TrimSpace(name),
		"updated_at": date.Now(ctx),
	}); err != nil {
		return nil, err
	}

	return s.findDevice(ctx, device.ID)
}

// Revoke revokes the user's active device and its active remember tokens, so
// that browser can no longer sign in through its remember cookie. A session
// still open there carries on. It reports false when the user has no such
// active device.
func (s *DeviceSessions) Revoke(ctx context.Context, userID, deviceID string) (bool, error) {
	device, err := s.activeDevice(ctx, userID, deviceID, false)
	if err != nil || device == nil {
		return false, err
	}

	return true, s.revoke(ctx, []any{s.deviceKeyOf(device.ID)})
}

// RevokeOthers revokes every active device of the user except currentDeviceID,
// and their active remember tokens. An empty currentDeviceID does nothing, so
// a request whose device is unknown never revokes the user's every device.
func (s *DeviceSessions) RevokeOthers(ctx context.Context, userID, currentDeviceID string) error {
	if strings.TrimSpace(currentDeviceID) == "" {
		return nil
	}
	user, err := s.userKey(userID)
	if err != nil {
		return err
	}
	query := s.devices().WhereEq(s.cfg.UserForeignKey, user).WhereNull("revoked_at")
	if current, ok := s.cfg.Keys.Primary.bind(currentDeviceID); ok {
		query = query.WhereNe("id", current)
	}
	ids, err := s.pluckKeys(ctx, query)
	if err != nil || len(ids) == 0 {
		return err
	}

	return s.revoke(ctx, ids)
}

// revoke marks the devices and their active remember tokens revoked.
func (s *DeviceSessions) revoke(ctx context.Context, deviceIDs []any) error {
	now := date.Now(ctx)

	return db.Transaction(ctx, func(ctx context.Context) error {
		if _, err := s.devices().WhereIn("id", deviceIDs).Update(ctx, db.Values{"revoked_at": now, "updated_at": now}); err != nil {
			return err
		}
		_, err := s.tokens().WhereIn("user_device_id", deviceIDs).WhereNull("revoked_at").Update(ctx, db.Values{"revoked_at": now, "updated_at": now})

		return err
	})
}

// Touch moves the device's last-seen and last-used times to now and
// dispatches [DeviceTouched], at most once per Cache.LastSeenThrottle for the
// user and device. A throttled call writes nothing.
func (s *DeviceSessions) Touch(ctx context.Context, userID string, device Device) error {
	key := s.cacheKey("last_seen", userID, device.ID)
	store := s.cache(ctx)
	if seen, err := store.Has(ctx, key); err != nil || seen {
		return err
	}

	now := date.Now(ctx)
	if _, err := s.devices().WhereEq("id", s.deviceKeyOf(device.ID)).Update(ctx, db.Values{
		"last_seen_at": now,
		"last_used_at": now,
		"updated_at":   now,
	}); err != nil {
		return err
	}
	device.LastSeenAt, device.LastUsedAt, device.UpdatedAt = &now, &now, &now

	if err := event.Dispatch(ctx, DeviceTouched{UserID: userID, Device: device}); err != nil {
		return err
	}
	if s.cfg.Cache.LastSeenThrottle <= 0 {
		return nil
	}

	return store.Put(ctx, key, true, s.cfg.Cache.LastSeenThrottle)
}

// RememberTokens returns the remember tokens of a device, revoked ones
// included, oldest first. Only their hashes are stored.
func (s *DeviceSessions) RememberTokens(ctx context.Context, deviceID string) ([]RememberToken, error) {
	key, ok := s.cfg.Keys.Primary.bind(deviceID)
	if !ok {
		return nil, nil
	}

	query := s.tokens().WhereEq("user_device_id", key).OrderBy("created_at").OrderBy("id")

	return query.Get[RememberToken](ctx)
}

// Prune deletes the devices revoked at least days ago, with their remember
// tokens, and returns how many devices it deleted. It works in chunks, so a
// large backlog doesn't hold one long transaction.
func (s *DeviceSessions) Prune(ctx context.Context, days int) (int, error) {
	const chunk = 1000
	cutoff := date.Now(ctx).AddDate(0, 0, -max(days, 1))
	deleted := 0
	for {
		ids, err := s.pluckKeys(ctx, s.devices().WhereNotNull("revoked_at").WhereLe("revoked_at", cutoff).OrderBy("id").Limit(chunk))
		if err != nil || len(ids) == 0 {
			return deleted, err
		}
		err = db.Transaction(ctx, func(ctx context.Context) error {
			// The foreign key cascades on delete, but deleting the tokens
			// first keeps a database with foreign keys switched off, such
			// as SQLite without the pragma, free of orphans too.
			if _, err := s.tokens().WhereIn("user_device_id", ids).Delete(ctx); err != nil {
				return err
			}
			n, err := s.devices().WhereIn("id", ids).Delete(ctx)
			deleted += int(n)

			return err
		})
		if err != nil || len(ids) < chunk {
			return deleted, err
		}
	}
}

// issueRememberToken stores the hash of token for the visit's device and
// revokes the device's other active tokens, so a device holds one live
// token. With create off, it binds the token only to a device the visit
// already has.
func (s *DeviceSessions) issueRememberToken(ctx context.Context, userID string, visit Visit, token string, create bool) (*Device, error) {
	var device *Device
	if create {
		resolved, err := s.cfg.Resolver.ResolveOrCreate(ctx, userID, visit)
		if err != nil {
			return nil, err
		}
		device = &resolved
	} else {
		existing, err := s.activeDevice(ctx, userID, visit.DeviceID, true)
		if err != nil || existing == nil {
			return nil, err
		}
		device = existing
	}

	now := date.Now(ctx)
	var expires any
	if s.cfg.RememberLifetime > 0 {
		expires = now.Add(s.cfg.RememberLifetime)
	}
	deviceKey := s.deviceKeyOf(device.ID)
	err := db.Transaction(ctx, func(ctx context.Context) error {
		if _, err := s.tokens().WhereEq("user_device_id", deviceKey).WhereNull("revoked_at").Update(ctx, db.Values{"revoked_at": now, "updated_at": now}); err != nil {
			return err
		}
		row := db.Values{
			"user_device_id": deviceKey,
			"token_hash":     s.cfg.TokenHasher.Hash(token),
			"last_used_at":   now,
			"expires_at":     expires,
			"created_at":     now,
			"updated_at":     now,
		}
		if id := s.cfg.Keys.Primary.generate(); id != "" {
			row["id"] = id
		}

		return s.tokens().Insert(ctx, row)
	})

	return device, err
}

// forgetToken revokes the active remember tokens of the user's device.
func (s *DeviceSessions) forgetToken(ctx context.Context, userID, deviceID string) error {
	device, err := s.activeDevice(ctx, userID, deviceID, true)
	if err != nil || device == nil {
		return err
	}
	now := date.Now(ctx)
	_, err = s.tokens().WhereEq("user_device_id", s.deviceKeyOf(device.ID)).WhereNull("revoked_at").Update(ctx, db.Values{"revoked_at": now, "updated_at": now})

	return err
}

// rememberedBy reports whether token is a live remember token of the user's
// active web device deviceID. With stamp on, a match marks the token and the
// device as used now.
func (s *DeviceSessions) rememberedBy(ctx context.Context, userID, deviceID, token string, stamp bool) (bool, error) {
	user, userOK := s.cfg.Keys.User.bind(userID)
	device, deviceOK := s.cfg.Keys.Primary.bind(deviceID)
	if !userOK || !deviceOK || strings.TrimSpace(token) == "" {
		return false, nil
	}
	now := date.Now(ctx)
	tokens, devices := s.cfg.Tables.RememberTokens, s.cfg.Tables.Devices
	ids, err := db.Table(tokens).
		Join(devices, devices+".id", "=", tokens+".user_device_id").
		WhereEq(tokens+".token_hash", s.cfg.TokenHasher.Hash(token)).
		WhereNull(tokens+".revoked_at").
		WhereGroup(func(q *db.Query) *db.Query {
			return q.WhereNull(tokens+".expires_at").OrWhereGt(tokens+".expires_at", now)
		}).
		WhereEq(devices+".id", device).
		WhereEq(devices+"."+s.cfg.UserForeignKey, user).
		WhereEq(devices+".type", TypeWeb).
		WhereNull(devices + ".revoked_at").
		Limit(1).
		Pluck[string](db.Writer(ctx), tokens+".id")
	if err != nil || len(ids) == 0 || !stamp {
		return len(ids) > 0, err
	}

	err = db.Transaction(ctx, func(ctx context.Context) error {
		tokenKey, _ := s.cfg.Keys.Primary.bind(ids[0])
		if _, err := s.tokens().WhereEq("id", tokenKey).Update(ctx, db.Values{"last_used_at": now, "updated_at": now}); err != nil {
			return err
		}
		_, err := s.devices().WhereEq("id", device).Update(ctx, db.Values{"last_used_at": now, "updated_at": now})

		return err
	})

	return true, err
}

// activeDevice returns the user's active device deviceID, or nil. With
// webOnly on, it matches only the web devices the package binds through its
// cookie. It reads from the write connection, because a replica may not have a
// device that the previous request created yet, which would create another.
func (s *DeviceSessions) activeDevice(ctx context.Context, userID, deviceID string, webOnly bool) (*Device, error) {
	user, err := s.userKey(userID)
	if err != nil {
		return nil, err
	}
	key, ok := s.cfg.Keys.Primary.bind(deviceID)
	if !ok {
		return nil, nil
	}
	query := s.deviceQuery().WhereEq("id", key).WhereEq(s.cfg.UserForeignKey, user).WhereNull("revoked_at")
	if webOnly {
		query = query.WhereEq("type", TypeWeb)
	}

	return firstOrNil(query.First[Device](db.Writer(ctx)))
}

func (s *DeviceSessions) findDevice(ctx context.Context, deviceID string) (*Device, error) {
	query := s.deviceQuery().WhereEq("id", s.deviceKeyOf(deviceID))

	return firstOrNil(query.First[Device](db.Writer(ctx)))
}

func firstOrNil(device Device, err error) (*Device, error) {
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	return &device, nil
}

func (s *DeviceSessions) devices() *db.Query {
	return db.Table(s.cfg.Tables.Devices)
}

func (s *DeviceSessions) tokens() *db.Query {
	return db.Table(s.cfg.Tables.RememberTokens)
}

// deviceQuery selects the devices table's columns under the names [Device]
// reads, which renames the configurable user foreign key to user_id.
func (s *DeviceSessions) deviceQuery() *db.Query {
	return s.devices().Select(
		"id", s.cfg.UserForeignKey+" as user_id", "type", "os_family", "name", "user_agent", "ip_address",
		"last_used_at", "last_seen_at", "revoked_at", "created_at", "updated_at",
	)
}

// pluckKeys returns the ids the query selects, bound for the primary key
// type.
func (s *DeviceSessions) pluckKeys(ctx context.Context, query *db.Query) ([]any, error) {
	ids, err := query.Pluck[string](ctx, "id")
	if err != nil {
		return nil, err
	}
	keys := make([]any, 0, len(ids))
	for _, id := range ids {
		keys = append(keys, s.deviceKeyOf(id))
	}

	return keys, nil
}

// deviceKeyOf binds the ID of a row the package read, which is always valid.
func (s *DeviceSessions) deviceKeyOf(id string) any {
	key, _ := s.cfg.Keys.Primary.bind(id)

	return key
}

func (s *DeviceSessions) userKey(userID string) (any, error) {
	key, ok := s.cfg.Keys.User.bind(userID)
	if !ok {
		return nil, fmt.Errorf("devicesessions: the user ID %q isn't a %s key: set Keys.User (DEVICE_SESSIONS_USER_KEY_TYPE) to the users table's key type", userID, s.cfg.Keys.User)
	}

	return key, nil
}

// cache returns the configured store, or else the application's default.
func (s *DeviceSessions) cache(ctx context.Context) *cache.Cache {
	if name := s.cfg.Cache.Store; name != "" {
		return cache.Use(name)
	}

	return cache.From(ctx)
}

// cacheKey joins the prefix, the key and its non-empty segments with colons.
func (s *DeviceSessions) cacheKey(key string, segments ...string) string {
	parts := make([]string, 0, len(segments)+2)
	for _, part := range append([]string{s.cfg.Cache.KeyPrefix, key}, segments...) {
		if part != "" {
			parts = append(parts, part)
		}
	}

	return strings.Join(parts, ":")
}
