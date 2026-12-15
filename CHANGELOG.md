# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

### Added

- Stdlib-only core package (`impersonate`) porting `lab404/laravel-impersonate` 1.7.8: `Manager` (`Take`, `TakeByID`, `Leave`, `Clear`, `IsImpersonating`, `IsImpersonatingOnGuard`, `Impersonator`, `ImpersonatorID`, `ImpersonatorGuardName`, `ImpersonatorGuardUsingName`, `CurrentAuthGuardName`, `FindUserByID`, `CanImpersonate`, `CanBeImpersonated`, `TakeRedirectTo`, `LeaveRedirectTo`), policy interfaces (`ImpersonatorPolicy`, `ImpersonatablePolicy`), credential-version and password-hash binding (`CredentialVersionProvider`, `PasswordHashProvider`), server-side single-use `GrantStore` (`MemoryGrantStore`), `CookieSealer` encryption hook, and four native Go fuzz targets.
- In-memory test doubles package (`impersonatetest`) for fast stdlib-only unit testing.
- Laravel for Go v0.3.0 adapter (`laravelimpersonate`): `Package[U]`, `IMPERSONATE_*` environment configuration, `Routes[U]` (`POST /impersonate/take/{id}/{guardName?}` and `POST /impersonate/leave`), `ProtectFromImpersonation` middleware, `TakeImpersonation` and `LeaveImpersonation` events, `impersonating` / `canImpersonate` / `canBeImpersonated` `html/template` view helpers, multi-guard support, encrypted remember-me cookie isolation via `crypt.From(r)`, and startup rejection of stateless `SESSION_DRIVER=cookie`.
- Full PHP parity conformance suite backed by 54 PHP-generated fixtures (`parity.toml`), threat model (`design/threat-model.md`), and documentation guide (`docs/`).

### Changed (deliberate hardening differences from PHP)

- Built-in routes require `POST` with explicit session CSRF token verification (in addition to `ValidateCSRFToken`) and emit `Cache-Control: no-store`, rather than `GET` routes.
- `Manager.Take` loads authoritative actor and target principals from the guard/provider, fails closed when policy interfaces are unimplemented, rejects multi-guard, self, and nested impersonation, regenerates session IDs and CSRF tokens on both `Take` and `Leave`, and binds `Leave` to target ID, guard, session ID, actor credential digest (unless `AllowPasswordlessActors` is enabled), and a single-use server-side grant.
- Omitted target guards on `Take` normalize to `DefaultImpersonatorGuard` (`"web"`) instead of `null`.
- Requires `go.laravel.com` v0.3.0 and Go 1.27 or newer.
