<div align="center">

# 📱 laravel-go-device-sessions

**Device-bound login sessions for [Laravel for Go](https://laravel.com/go/docs) — per-device "remember me" tokens, a "where am I signed in" list, and revoke/rename, on the same schema as [laravel-device-sessions](https://github.com/kirchDev/laravel-device-sessions).**

[![Go Reference](https://pkg.go.dev/badge/github.com/kirchDev/laravel-go-device-sessions.svg)](https://pkg.go.dev/github.com/kirchDev/laravel-go-device-sessions)
[![Release](https://img.shields.io/github/v/release/kirchDev/laravel-go-device-sessions?style=flat-square&color=4f46e5)](https://github.com/kirchDev/laravel-go-device-sessions/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/kirchDev/laravel-go-device-sessions/ci.yml?branch=main&style=flat-square&label=tests)](https://github.com/kirchDev/laravel-go-device-sessions/actions/workflows/ci.yml)
[![Go](https://img.shields.io/github/go-mod/go-version/kirchDev/laravel-go-device-sessions?style=flat-square&color=00add8)](go.mod)
[![License: MIT](https://img.shields.io/github/license/kirchDev/laravel-go-device-sessions?style=flat-square&color=10b981)](LICENSE)

**Looking for Laravel or Laravel for Rust?** → [laravel-device-sessions](https://github.com/kirchDev/laravel-device-sessions) · [laravel-rust-device-sessions](https://github.com/kirchDev/laravel-rust-device-sessions)

</div>

---

```go
devices, _ := devicesessions.From(r).List(r, auth.ID(r)) // every browser signed in, with masked IP, OS and last-seen
```

That's it. Every remember-me login gets its own device row and token — without touching your login handlers.

## 📦 Installation

```bash
go get github.com/kirchDev/laravel-go-device-sessions
```

List the package in `bootstrap/app.go` and wrap your users in `devicesessions.Users`. The package brings its settings, the migrations, the `device-sessions:prune` command and the `devicesessions.From(ctx)` service:

```go
import (
	devicesessions "github.com/kirchDev/laravel-go-device-sessions"
	laravel "go.laravel.com"
)

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{devicesessions.New[models.User]()},
		Users: []laravel.UserProvider{
			laravel.Users[models.User](devicesessions.Users[models.User]{}), // was auth.ModelUsers
		},
		// ...
	}
}
```

`models.User` is the type your `auth.Session` has. It needs what the `User` model of a new application has: a `RememberToken *string` field that `AuthRememberToken` returns, and an `AuthIdentifier` that returns the primary key.

Then attach the tracking middleware to your authenticated routes:

```go
route.Middleware(auth.Authenticate{}, devicesessions.Track{}).Group(func(route *routing.Router) {
	// ...authenticated routes
})
```

That's the whole wiring: remember-me logins are now device-bound, and the device list fills itself. The migrations run with your own on the next `migrate`.

If your application turns on `m.StatefulAPI`, append `devicesessions.Session[models.User]{}` to the web group in place of `auth.Session[models.User]{}`. Laravel builds the API group's authentication itself, and without the wrapper an API call would make a remembered browser forget its login.

> [!IMPORTANT]
> Set table names and key types (`DEVICE_SESSIONS_TABLE_*`, `DEVICE_SESSIONS_PRIMARY_KEY_TYPE`, `DEVICE_SESSIONS_USER_KEY_TYPE`) **before** you migrate — the migrations bake them into the schema, and the user key type must match your users table's key.

## ✨ Features

- **🔐 Device-bound remember-me** — `Users` binds each remember token to a device row and cookie instead of the users table's single `remember_token` column: one live token per device, rotated at every login.
- **📋 "Where am I signed in"** — list active devices (OS, friendly name, masked IP, last seen), revoke one, revoke all others, or rename.
- **🕵️ Privacy-respecting** — IP masking on by default (IPv4 → /24, IPv6 → /48), swappable through the `IPMasker` interface.
- **🔌 Login-flow-agnostic** — works under any login handler, and with Laravel's own [two-factor authentication](https://laravel.com/go/docs/two-factor-authentication); `BindDevice` bridges a challenge step of your own.
- **🧩 Swappable collaborators** — name parsing, OS detection, cookie policy, IP masking, token hashing and device resolution are interfaces with sensible defaults.
- **🧰 Configurable schema** — table names, the user foreign key and key types (`id` / `uuid` / `ulid`).
- **📡 Event-driven** — `DeviceTouched` lets you react without the package assuming your schema.
- **🔁 Shared database with laravel-device-sessions** — same tables, same migration names: a PHP and a Go application can share devices and tokens.

## 📱 Managing devices

The package ships **no routes** — every operation is a method on the service, so the response shape stays yours:

```go
s := devicesessions.From(r)
userID := auth.ID(r)

devices, err := s.List(r, userID)                        // active devices, last seen first
ok, err := s.Revoke(r, userID, deviceID)                 // revoke one (+ its tokens)
err = s.RevokeOthers(r, userID, devicesessions.CurrentDeviceID(r)) // keep only this device
device, err := s.Rename(r, userID, deviceID, "Work laptop")
```

`devicesessions.CurrentDeviceID(r)` returns the device the request runs on, so you can flag "this device" in the list. `s.Device(r, userID, id)` returns a `DeviceNotFound` error that answers 404 for a device the user doesn't own.

To sign out everywhere else, call `auth.LogoutOtherDevices(r, password)`: it checks the password and ends the other sessions, and the package revokes the other devices. Personal access tokens aren't devices: `Track` skips a request without a session.

## 🧩 Swappable collaborators

Every host-facing behaviour is an interface on `Config` with a default implementation — replace any of them in `New`:

```go
devicesessions.New[models.User](func(cfg *devicesessions.Config) {
	cfg.IPMasker = support.StrictIPMasker{}
})
```

<details>
<summary>All collaborators and their defaults</summary>

| `Config` field | Interface             | Default              | Controls                                |
| :------------- | :-------------------- | :------------------- | :-------------------------------------- |
| `Resolver`     | `DeviceResolver`      | `DefaultResolver`    | cookie → bootstrap cache → create flow  |
| `DeviceNames`  | `DeviceNameResolver`  | `DefaultDeviceNames` | User-Agent → "Chrome on Windows"        |
| `OSFamilies`   | `OSFamilyDetector`    | `DefaultOSFamilies`  | User-Agent → `OSFamily`                 |
| `Cookies`      | `DeviceCookieFactory` | `CookieBuilder`      | device cookie name / lifetime / SameSite |
| `IPMasker`     | `IPMasker`            | `DefaultIPMasker`    | IP minimisation (IPv4 /24, IPv6 /48)    |
| `TokenHasher`  | `RememberTokenHasher` | `SHA256TokenHasher`  | at-rest token hashing                   |

</details>

## 📡 Events and two-factor logins

`Touch` dispatches `DeviceTouched` on a real (throttled) write — listen instead of patching the package, e.g. to stamp your own user column:

```go
Listeners: []laravel.Listener{
	laravel.Listen(func(ctx context.Context, e devicesessions.DeviceTouched) error {
		_, err := db.Table("users").WhereEq("id", e.UserID).Update(ctx, db.Values{"last_seen_at": date.Now(ctx)})
		return err
	}),
},
```

The package listens to auth's own [events](https://laravel.com/go/docs/authentication#events) in turn:

- **Signed out on the other devices** → revokes all other devices of the user: after `auth.LogoutOtherDevices`, `auth.UpdatePassword`, and turning two-factor authentication on or off. On by default, toggle with `DEVICE_SESSIONS_EVENTS_ENABLED` and `DEVICE_SESSIONS_REVOKE_OTHER_DEVICES_ON_OTHER_DEVICE_LOGOUT`.
- **`auth.LogoutCurrentDevice`** → revokes this device's remember token.
- **Two-factor challenge** → binds the device before the code is entered, so the completed login lands on the same device. For a challenge that isn't Laravel's, call `devicesessions.BindDevice(r, userID)` yourself. See [Bridge a two-factor flow](docs/2.guides/2.bridge-a-two-factor-flow.md).

## 🧹 Pruning revoked devices

Revoked devices are kept (audit/undo window), then pruned. The command ships **unscheduled** — add it to your schedule with `s.Command("device-sessions:prune").DailyAt("03:10")`:

```bash
laravel device-sessions:prune            # retention from DEVICE_SESSIONS_PRUNE_RETENTION_DAYS (180)
laravel device-sessions:prune --days=90
```

## 🔁 Sharing a database with laravel-device-sessions

The migrations carry the same names, tables, columns and indexes as [laravel-device-sessions](https://github.com/kirchDev/laravel-device-sessions)' for the same settings, and tokens are hashed the same way, so a device created by one application shows up in the other. The [guide](docs/2.guides/3.share-a-database-with-laravel-device-sessions.md) lists the settings to align and what each side's cookies can and can't do.

## 🚨 Errors and startup checks

`Device` returns `DeviceNotFound`, which answers **404**. A remember-me login or `BindDevice` on a route without the web group's `Bind` middleware returns `NotBound`, which answers **500** — that one is a setup mistake. Both pass through `web.Fail` as they are.

`Register` checks every setting when the application starts — table and column names, key types, the cookie name, lifetimes, `SameSite=None` without `Secure` — so a typo stops the deploy instead of the first login.

## ⚙️ Configuration

Every setting has an environment variable; configure functions passed to `New` run after the environment and win.

<details>
<summary>All settings</summary>

| Env                                                          | `Config` field                                 | Default                       |
| :----------------------------------------------------------- | :--------------------------------------------- | :---------------------------- |
| `DEVICE_SESSIONS_TABLE_USERS`                                | `Tables.Users`                                 | `users`                       |
| `DEVICE_SESSIONS_TABLE_DEVICES`                              | `Tables.Devices`                               | `user_devices`                |
| `DEVICE_SESSIONS_TABLE_REMEMBER_TOKENS`                      | `Tables.RememberTokens`                        | `user_device_remember_tokens` |
| `DEVICE_SESSIONS_USER_FOREIGN_KEY`                           | `UserForeignKey`                               | `user_id`                     |
| `DEVICE_SESSIONS_PRIMARY_KEY_TYPE`                           | `Keys.Primary`                                 | `id` (`uuid`, `ulid`)         |
| `DEVICE_SESSIONS_USER_KEY_TYPE`                              | `Keys.User`                                    | `id` (`uuid`, `ulid`)         |
| `DEVICE_SESSIONS_COOKIE_NAME`                                | `Cookie.Name`                                  | `device`                      |
| `DEVICE_SESSIONS_COOKIE_LIFETIME`                            | `Cookie.Lifetime` (minutes)                    | `525600` (a year)             |
| `DEVICE_SESSIONS_COOKIE_PATH`                                | `Cookie.Path`                                  | `/`                           |
| `DEVICE_SESSIONS_COOKIE_SAME_SITE`                           | `Cookie.SameSite`                              | `lax` (`strict`, `none`)      |
| `DEVICE_SESSIONS_COOKIE_SECURE`                              | `Cookie.Secure`                                | `false`: follows the session  |
| `DEVICE_SESSIONS_COOKIE_HTTP_ONLY`                           | `Cookie.HTTPOnly`                              | `true`                        |
| `DEVICE_SESSIONS_CACHE_STORE`                                | `Cache.Store`                                  | the default store             |
| `DEVICE_SESSIONS_CACHE_KEY_PREFIX`                           | `Cache.KeyPrefix`                              | `device_sessions`             |
| `DEVICE_SESSIONS_CACHE_BOOTSTRAP_TTL`                        | `Cache.BootstrapTTL` (seconds)                 | `60`                          |
| `DEVICE_SESSIONS_CACHE_LAST_SEEN_THROTTLE`                   | `Cache.LastSeenThrottle` (seconds)             | `60`                          |
| `DEVICE_SESSIONS_REMEMBER_LIFETIME`                          | `RememberLifetime` (minutes, `0` = never)      | `0`                           |
| `DEVICE_SESSIONS_EVENTS_ENABLED`                             | `Events.Enabled`                               | `true`                        |
| `DEVICE_SESSIONS_REVOKE_OTHER_DEVICES_ON_OTHER_DEVICE_LOGOUT` | `Events.RevokeOtherDevicesOnOtherDeviceLogout` | `true`                        |
| `DEVICE_SESSIONS_PRUNE_RETENTION_DAYS`                       | `PruneRetentionDays`                           | `180`                         |

</details>

## 📚 Documentation

How a device is bound, what a row records, and guides for a device list page, a two-factor bridge and a database shared with Laravel: [docs/](docs/index.md). The API reference is on [pkg.go.dev](https://pkg.go.dev/github.com/kirchDev/laravel-go-device-sessions).

## 🤝 Contributing

PRs welcome — branch off and target `dev`. Conventional Commits required (enforced via commitlint); husky lints and formats on `git commit`. `go test ./...` runs the suite on in-memory SQLite, each test on its own application — no host app required. Setup and the full set of checks: [CONTRIBUTING.md](CONTRIBUTING.md).

> [!TIP]
> Run `pnpm check:fix` (meta tooling) and `gofmt -s -w .` before pushing — CI will catch what husky missed.

## 🛣️ Versioning

[Semantic Versioning](https://semver.org/) via [bumpthis](https://github.com/kirchDev/bumpthis) — see [CHANGELOG.md](CHANGELOG.md). Laravel for Go is pre-1.0 as well, so a minor release of this module may follow a breaking `go.laravel.com` minor.

## 📄 License

[MIT](LICENSE) © [Titus Kirch](https://github.com/TitusKirch/) / [IT-Dienstleistungen Titus Kirch](https://kirch.dev)
