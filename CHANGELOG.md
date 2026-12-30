# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

### Changed

- Clarified that changing the session ID yourself during impersonation signs the user out.

## [0.4.0] - 2026-12-30

### Changed

- **Breaking:** Ordinary login and logout events now end impersonation immediately.

### Migration from 0.3

Before, applications called the cleanup hook after a normal login. After upgrading,
let the package handle those events. Finish active impersonations before upgrading.

The package listens for `LoggedIn`, `LoggedOut` and `CurrentDeviceLoggedOut` on web requests. A normal login ends impersonation even for the same user. The package ignores its own login during take and leave. Keep `laravelimpersonate.Clear(r)` for custom authentication that bypasses these events.

## [0.3.0] - 2026-12-28

Requires `go.laravel.com` v0.7.0 (was v0.4.0).

### Changed

- **Breaking:** requires `go.laravel.com` v0.7.0 (was v0.4.0).

### Migration from 0.2

Before, your application's `go.mod` listed:

```go
require (
    github.com/bowerbird-si/laravel-go-impersonate v0.2.0
    go.laravel.com v0.4.0
)
```

Update both dependencies:

```sh
go get go.laravel.com@v0.7.0 github.com/bowerbird-si/laravel-go-impersonate@v0.3.0
go mod tidy
```

After, your `go.mod` should list:

```go
require (
    github.com/bowerbird-si/laravel-go-impersonate v0.3.0
    go.laravel.com v0.7.0
)
```

No package API changes are needed.

## [0.2.0] - 2026-12-17

Requires `go.laravel.com` v0.4.0 (was v0.3.0).

### Changed

- **Breaking:** requires `go.laravel.com` v0.4.0 (was v0.3.0).

### Migration from 0.1

Before, your application's `go.mod` listed:

```go
require (
    github.com/bowerbird-si/laravel-go-impersonate v0.1.1
    go.laravel.com v0.3.0
)
```

Update both dependencies:

```sh
go get go.laravel.com@v0.4.0 github.com/bowerbird-si/laravel-go-impersonate@v0.2.0
go mod tidy
```

After, your `go.mod` should list:

```go
require (
    github.com/bowerbird-si/laravel-go-impersonate v0.2.0
    go.laravel.com v0.4.0
)
```

No package API changes are needed.

## [0.1.1] - 2026-12-15

### Fixed

- Wrap `laravelimpersonate.New[User]()` and other inline code identifiers in `docs/home.toml` in backticks so Markdown renderers do not parse `[User]()` as an empty link (#8).

## [0.1.0] - 2026-12-15

### Added

- Stdlib-only core package (`impersonate`) porting `lab404/laravel-impersonate` 1.7.8: `Manager` (`Take`, `TakeByID`, `Leave`, `Clear`, `IsImpersonating`, `IsImpersonatingOnGuard`, `Impersonator`, `ImpersonatorID`, `ImpersonatorGuardName`, `ImpersonatorGuardUsingName`, `CurrentAuthGuardName`, `FindUserByID`, `CanImpersonate`, `CanBeImpersonated`, `TakeRedirectTo`, `LeaveRedirectTo`), policy interfaces (`ImpersonatorPolicy`, `ImpersonatablePolicy`), credential-version and password-hash binding (`CredentialVersionProvider`, `PasswordHashProvider`), server-side single-use `GrantStore` (`MemoryGrantStore`), `CookieSealer` encryption hook, and four native Go fuzz targets.
- In-memory test doubles package (`impersonatetest`) for fast stdlib-only unit testing.
- Laravel for Go v0.3.0 adapter (`laravelimpersonate`): `Package[U]`, `IMPERSONATE_*` environment configuration, `Routes[U]` (`POST /impersonate/take/{id}/{guardName?}` and `POST /impersonate/leave`), `ProtectFromImpersonation` middleware, `TakeImpersonation` and `LeaveImpersonation` events, `impersonating` / `canImpersonate` / `canBeImpersonated` `html/template` view helpers, multi-guard support, per-session request serialization, fail-closed encrypted remember-me cookie isolation via `crypt.From(r)`, and startup rejection of stateless `SESSION_DRIVER=cookie`.
- Full PHP parity conformance suite backed by 54 PHP-generated fixtures (`parity.toml`: 33 covered, 9 diverged, 0 planned), threat model (`design/threat-model.md`), and documentation guide (`docs/`).

### Changed (deliberate hardening differences from PHP)

- Built-in routes require `POST` with explicit session CSRF token verification (in addition to `ValidateCSRFToken`) and emit `Cache-Control: no-store`, rather than `GET` routes; refused `CanBeImpersonated()` targets return HTTP 403 Forbidden rather than redirecting back.
- `Manager.Take` reloads authoritative actor and target principals from their guard providers, fails closed when policy interfaces are unimplemented, rejects multi-guard, self, and nested impersonation, regenerates session IDs and CSRF tokens on both `Take` and `Leave`, and binds `Leave` to target ID, guard, session ID, actor credential digest (unless `AllowPasswordlessActors` is enabled), and a bounded single-use server-side grant.
- Omitted target guards on `Take` normalize to `DefaultImpersonatorGuard` (`"web"`) instead of `null`, and `CanBeImpersonated` checks both `AuthIdentifier` and concrete Go model type.
- Requires `go.laravel.com` v0.3.0 and Go 1.27 or newer.
