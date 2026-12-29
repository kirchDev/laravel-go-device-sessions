# laravel-go-device-sessions

A Go **library module**, not an app: device-bound login sessions for [Laravel for Go](https://laravel.com/go/docs) (`go.laravel.com`) — a device row per browser, remember-me tokens bound to it, and list/rename/revoke. Module `github.com/kirchDev/laravel-go-device-sessions`, package `devicesessions`. It follows Laravel for Go's package guide (https://laravel.com/go/docs/packages). There is no host app: each test builds its own application with `newApp` in `helpers_test.go` (`laraveltest.New`, `RefreshDatabase`) on in-memory SQLite.

## Commands

- `go test ./...`, `gofmt -s -l .` (must print nothing; fix with `gofmt -s -w .`), `go vet ./...`, `golangci-lint run`.
- `pnpm check` / `check:fix` — oxlint + oxfmt over JS, JSON, YAML and Markdown, the TypeScript typecheck, and the permission-policy parity check.
- The full local check is `pnpm check && test -z "$(gofmt -s -l .)" && go vet ./... && golangci-lint run && go test ./...`.
- Conventional Commits, enforced by commitlint. Never `--no-verify` unless asked. bumpthis cuts releases on `main`; the tag is the release, the Go module proxy serves it.

## Architecture

- `devicesessions.go` wires everything: `New` / `Register` read `Config` from `app.Env()` (`config.go`), apply the configure functions, fill unset collaborators, validate, then register the service (`From(ctx)`), the migrations, the prune command, `Bind` on the web group and the listeners for auth's events. `New[U]` takes the user type because those events are generic in it. `Register` assigns, never appends, so running it twice is harmless.
- `Bind` (`middleware.go`) records the request in the context — device cookie, the `remember_web` cookie's ID and token, user agent, IP, session — because `auth.Users` methods only get a context. It runs before the application's `auth.Session`, since packages' middleware is appended first. `Session` wraps `auth.Session` for `StatefulAPI`: Laravel builds the API guard from known web middleware only, so `Session.APIGuard` adds `Bind` to it.
- `Users` (`users.go`) wraps `auth.Users`: `Find` hands auth the remember token only when the request's device cookie matches the token's device; `UpdateRememberToken` stores the token's hash on the device instead of the users table. It must forward every optional interface `auth.ModelUsers` implements (`EmailVerifier`, `TwoFactorUpdater`), or auth stops finding it.
- `events.go` holds the listeners: `bindLogin` (a login whose user already held a token), `bindChallenge` (two-factor), `forgetOnLogout`, and the revocation of other devices, the only part `Config.Events` switches. Auth reports their errors instead of failing the request.
- `DefaultResolver` (`resolve.go`): device cookie → bootstrap cache keyed on user and session ID → new row. `Track` and `BindDevice` call it too.
- Table names, the user foreign key and key types come from `Config` at run time — in the queries and in the migrations. Devices are plain structs over `db.Table`; `deviceQuery` aliases the foreign key to `user_id`.
- Migrations run without the application's context, so they cannot reach the service: `migrations.For(schema)` closes over the settings, and `migrations.All` is `For(Default)`.
- `KeyType.bind` (`keys.go`) rejects a malformed key before it reaches a query, so a forged cookie never makes PostgreSQL fail on a `uuid` column.

## Things that are easy to get wrong

- Never write a remember token, or its plaintext, to the users table. `withoutColumnToken` clears a value left there, because auth reuses a non-empty token at login instead of issuing one `Users` could bind.
- The column may hold `<generation>:`, the 20-character prefix auth starts when a user disables two-factor authentication. Auth signs it into the session, so a loaded user must always hold a token of that generation, and dropping it would revive sessions from before two-factor authentication. The format is auth's own (`tokenGeneration`); the two-factor tests catch a change.
- `UpdateRememberToken` with the session already holding the user is auth rotating the token at logout or a password change: it may only replace the token of an existing device, never create one.
- Keep the bootstrap cache step in any resolver: a login and its two-factor request run before the queued cookie comes back, and would otherwise create two devices.
- `RevokeOthers` with an empty current device does nothing. Keep it that way — an unknown device must never revoke every device.
- The coupling to auth's `remember_web` cookie format (JSON `id`/`token`) is deliberate; a `go.laravel.com` upgrade that changes it breaks remember-me. The remember tests catch it.
- The migrations keep laravel-device-sessions' names (`0001_01_01_<sequence>_<name>`), columns and fixed index names, so a shared database counts them as run. Don't rename them; a new migration takes the next sequence number.
- `.golangci.yml` turns off staticcheck's SA4023 only, because it panics on cached facts for Go 1.27 generic methods. A lint panic after an edit is that bug; don't chase it in the code.
- Call a generic method (`Get[T]`, `First[T]`, `Pluck[T]`, …) on a variable or parameter, never at the end of a chain: `query := s.deviceQuery().WhereEq(…); return query.Get[Device](ctx)`. CodeQL's Go extractor (2.27.6) labels a generic method's type parameter through the method, which only has a label once its receiver type was extracted earlier in the same file; a chain extracts the method's type before its receiver, so the first such call in a file panics with `Object has no scope` and code scanning fails. Reproduce with `codeql database create --language=go`.
- Errors the package returns carry a `StatusCode()`; don't return a bare `errors.New` from a public function where a typed error fits.
- `laraveltest.RefreshDatabase` migrates an application built from the options passed to `laraveltest.New`, before any `laraveltest.OptionFunc` runs: change routes, middleware and migrations through `appOptions` and `startApp`.
- `laravel.ServicesOf` panics without an application scope: tests take their context from `client.Context()`.
- Console output from `Info` and errors goes to stderr; assert it with `AssertErrorOutputContains`.
- Code comments explain the why on their own terms — don't justify code by pointing at the PHP package.
