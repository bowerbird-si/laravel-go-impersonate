# Security

Review the trust boundaries, authorization guarantees, session and cookie isolation, and application responsibilities for `laravel-go-impersonate`.

For vulnerability reporting and supported versions, see [SECURITY.md](../SECURITY.md). For the full threat model, see [design/threat-model.md](../design/threat-model.md).

## What this package enforces

- **Fail-closed authorization on authoritative principals:** `Manager.Take` and `TakeByID` load the acting user from the active guard (and provider when resolvable) and load the target user fresh from the target guard's provider, ignoring caller-supplied struct attributes. Both `CanImpersonate` and `CanBeImpersonated` are checked on every call, and user types that implement neither interface nor custom `Policy` callbacks fail closed.
- **Single-guard, non-self, non-nested enforcement:** Ambiguous multi-guard sessions (`ErrMultipleGuardsAuthenticated`), self-impersonation on the same guard (`ErrSelfImpersonation`), and chained impersonation while any impersonation or quarantine state exists (`ErrAlreadyImpersonating`) are rejected in both core and HTTP handlers.
- **POST + explicit CSRF protection:** `laravelimpersonate.Routes` registers `POST` endpoints only (`impersonate` and `impersonate.leave`). Both handlers verify the current session CSRF token directly in addition to `middleware.ValidateCSRFToken`, rejecting missing or stale tokens even when `Sec-Fetch-Site: same-origin` is present. All `/impersonate/` responses (including 403 and 405 responses) emit `Cache-Control: no-store`.
- **Server-side session regeneration:** `Session.Regenerate()` runs on both `Take` and `Leave`, rotating the session ID and CSRF token across every privilege boundary. `laravelimpersonate` rejects stateless `SESSION_DRIVER=cookie` at startup (`ErrInvalidConfig`) because cookie sessions cannot revoke prior cookies on regeneration.
- **Bound, single-use leave integrity and quarantine on failure:** `Leave` accepts no user ID or guard argument from callers or requests. It verifies the target user ID, target guard, active session ID (catching out-of-band logins even for the same user ID), a constant-time SHA-256 digest of the impersonator's credential version (required unless `AllowPasswordlessActors` is explicitly enabled), and an atomic single-use server-side `GrantStore` entry. On verification failure, `failClosedCleanup` logs out every authenticated guard, invalidates/regenerates the session, and retains a quarantine marker if logout or regeneration fails so `ProtectFromImpersonation` remains active.
- **Sealed remember-me and password-hash isolation:** On `Take`, every incoming cookie matching `RememberPrefix` (and `remember_web` in `laravelimpersonate`) is encrypted at rest via `CookieSealer` (`crypt.From(r)` in `laravelimpersonate`, even when `SESSION_ENCRYPT=false`) before being stored in session and expired from the browser. Missing cookie-queue support fails closed (`ErrNoCookieQueue`). On `Leave`, saved cookies are unsealed and restored without rotating stored remember tokens. Per-guard password-hash / fingerprint keys track the active user, and cross-guard `web` logouts clear `auth.User` on the active request immediately.
- **Open-redirect and header-injection defence:** All redirect destinations and `back` redirects are validated to stay on the same origin as relative paths without `\r`, `\n`, `\x00`, or backslashes.

## What your application must still do

- **Define explicit authorization policies:** Keep `CanImpersonate()` restricted to trusted support or admin roles and return `false` from `CanBeImpersonated()` for privileged accounts (such as super-admins).
- **Use a server-side session driver and shared grant store in multi-instance deployments:** Configure `database`, `redis`, or `file` sessions, and provide a shared `impersonate.GrantStore` via `cfg.GrantStore` when running more than one application instance.
- **Mount routes under the `web` middleware stack:** Keep `EncryptCookies`, `StartSession`, `ValidateCSRFToken`, and `auth.Session[U]{}` active on impersonation routes.
- **Protect sensitive actions:** Attach `ProtectFromImpersonation` to password changes, MFA management, API token creation, billing changes, and account deletion routes.
- **Audit impersonation sessions:** Subscribe to `TakeImpersonation` and `LeaveImpersonation` events and record who impersonated whom, when, and from which guard.
- **Clear state on custom logins:** If your application switches users via a custom `auth.Login` handler without logging out first, call `laravelimpersonate.Clear(r)`.
