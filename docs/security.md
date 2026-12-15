# Security

Review the trust boundaries, authorization guarantees, session and cookie isolation, and application responsibilities for `laravel-go-impersonate`.

For vulnerability reporting and supported versions, see [SECURITY.md](../SECURITY.md). For the full threat model, see [design/threat-model.md](../design/threat-model.md).

## What this package enforces

- **Fail-closed authorization on every take:** `Manager.Take` unconditionally checks both `CanImpersonate` on the actor and `CanBeImpersonated` on the target, verifies that the actor matches the currently authenticated user, and denies access when a user type implements neither interface nor custom `Policy` callbacks.
- **No self or nested impersonation:** Self-impersonation on the same guard (`ErrSelfImpersonation`) and chained impersonation while already impersonating (`ErrAlreadyImpersonating`) are rejected in both core and HTTP handlers.
- **CSRF protection on built-in routes:** `laravelimpersonate.Routes` registers `POST` endpoints only (`impersonate` and `impersonate.leave`) so `middleware.ValidateCSRFToken` guards every identity switch.
- **Session and CSRF regeneration:** `Session.Regenerate()` runs on both `Take` and `Leave`, rotating the session ID and CSRF token across every privilege boundary.
- **Server-side leave integrity and credential binding:** `Leave` accepts no user ID or guard argument from callers or requests. It reads only server-side session state, verifies a SHA-256 digest of the impersonator's password hash in constant time (`subtle.ConstantTimeCompare`), and fails closed (logging out the active guard, clearing impersonation keys, and regenerating the session) if state is corrupt, the impersonator was deleted, or the impersonator's password changed.
- **Remember-me and password-hash isolation:** On `Take`, incoming cookies matching the configured `remember_web` prefix (strict prefix match) are saved in the session and expired from the browser so the browser cannot silently re-authenticate as the impersonator while impersonating. On `Leave`, the saved cookie is restored and removed from the session. Quiet login/logout never rotates stored remember tokens. Per-guard password-hash / fingerprint keys track the active user.
- **Open-redirect and header-injection defence:** All redirect destinations and `back` redirects are validated to stay on the same origin as relative paths without `\r`, `\n`, `\x00`, or backslashes. Impersonation responses include `Cache-Control: no-store`.

## What your application must still do

- **Define explicit authorization policies:** Keep `CanImpersonate()` restricted to trusted support or admin roles and return `false` from `CanBeImpersonated()` for privileged accounts (such as super-admins).
- **Mount routes under the `web` middleware stack:** Keep `EncryptCookies`, `StartSession`, `ValidateCSRFToken`, and `auth.Session[U]{}` active on impersonation routes.
- **Protect sensitive actions:** Attach `ProtectFromImpersonation` to password changes, MFA management, API token creation, billing changes, and account deletion routes.
- **Audit impersonation sessions:** Subscribe to `TakeImpersonation` and `LeaveImpersonation` events and record who impersonated whom, when, and from which guard.
- **Clear state on custom logins:** If your application switches users via a custom `auth.Login` handler without logging out first, call `laravelimpersonate.Clear(r)`.
