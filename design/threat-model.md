# Threat model

`laravel-go-impersonate` switches the authenticated user stored in an HTTP session so an authorized operator can act as another user and later return to their own account, porting `lab404/laravel-impersonate` 1.7.8 with security-hardened defaults.

## Trust boundaries

| Trusted | Untrusted |
| --- | --- |
| Application configuration (`impersonate.Config`, `laravelimpersonate.Config`, session keys, guard definitions, redirect defaults) | Incoming HTTP requests: route parameters (`{id}`, `{guardName}`), form bodies, query strings, `Referer` headers, and cookies |
| Server-side session storage (`session.Session` / `impersonate.Session`, encrypted when using the cookie driver) | Client-submitted target user IDs, guard names, and CSRF tokens |
| User repository and authorization policy hooks (`CanImpersonate`, `CanBeImpersonated`) | Any request claiming to leave impersonation or bypass protected routes |

Adversaries:

- An unprivileged authenticated user attempting horizontal or vertical privilege escalation by invoking take routes or calling `Take` on a target user (such as an administrator).
- An authorized impersonator attempting nested impersonation (chaining `A -> B -> C` to obscure attribution or reach targets `A` could not reach directly) or self-impersonation.
- A remote third-party site attempting cross-site request forgery (CSRF) against take or leave endpoints via `<img>`, links, or auto-submitting forms.
- An attacker who observed or planted a pre-impersonation session ID or CSRF token attempting session fixation across the privilege transition.
- An attacker attempting to forge or manipulate a `leave` request to authenticate as an arbitrary user.
- A malicious link or crafted `Referer` / session redirect override attempting an open redirect or HTTP header injection (`\r\n`).
- An impersonating session attempting to access sensitive endpoints guarded by `ProtectFromImpersonation` (for example billing, password changes, or 2FA management).

## Assets

- **Authentication identity integrity:** only an authenticated, authorized impersonator may enter impersonation; leaving impersonation restores strictly the original impersonator recorded in server-side session state, never an arbitrary caller-supplied user.
- **Authorization boundary:** both `CanImpersonate()` on the actor and `CanBeImpersonated()` on the target must succeed on every impersonation attempt, failing closed when a user type does not implement the policy hooks.
- **Session and CSRF isolation:** session IDs and CSRF tokens must be regenerated on both `Take` and `Leave` so tokens from one identity cannot be reused after a privilege change.
- **Remember-me and password-hash isolation:** the impersonator's remember-me cookie must not remain active in the browser during impersonation, remember tokens in user storage must not be rotated by quiet switches, and password-hash / password-fingerprint session keys must track the active identity.
- **Auditability:** `TakeImpersonation` and `LeaveImpersonation` events must fire with accurate impersonator, impersonated, and guard metadata, without firing spurious `Login` or `Logout` events.
- **Route protection:** `ProtectFromImpersonation` must deny access whenever the session is impersonating (and fail closed if no session is present).

## Threats and mitigations

| Threat | Mitigation | Where |
| --- | --- | --- |
| Privilege escalation via missing policy checks or direct manager calls | Both `CanImpersonate` (on actor) and `CanBeImpersonated` (on target) are enforced inside `Manager.Take` on every call, not only in the HTTP handler. Users that do not implement `ImpersonatorPolicy` or `ImpersonatablePolicy` (without explicit `Policy` overrides) fail closed (`false`). | `user.go`, `manager.go`, `laravelimpersonate/routes.go` |
| Self-impersonation and nested impersonation | `Manager.Take` unconditionally rejects self-impersonation (same identifier on the same guard, returning `ErrSelfImpersonation` / HTTP 403) and nested impersonation (any impersonation session key already present, returning `ErrAlreadyImpersonating` / HTTP 403). | `manager.go`, `laravelimpersonate/routes.go` |
| Cross-site request forgery on take/leave routes | Built-in routes register `POST /impersonate/take/{id}`, `POST /impersonate/take/{id}/{guardName}`, and `POST /impersonate/leave` on the Laravel `web` middleware group so `middleware.ValidateCSRFToken` protects every state change (deliberate hardening divergence from upstream `GET` routes). | `laravelimpersonate/routes.go` |
| Session fixation or CSRF token reuse across privilege boundaries | `Session.Regenerate()` (rotating both session ID and CSRF token) is invoked on every `Take` and every `Leave`. Failure to regenerate aborts the transition before switching auth state. | `manager.go`, `laravelimpersonate/adapter.go` |
| Arbitrary user takeover or stale credential restore via `Leave` | `Leave()` accepts no target user ID or guard argument from callers or HTTP requests; it reads strictly server-side session keys (`session_key`, `session_guard`, `session_guard_using`). Missing, non-string, or partial session state fails closed (`ErrCorruptState`), clearing impersonation keys. `Take()` also records a SHA-256 digest of the impersonator's password hash in `_impersonate_actor_credential` and `Leave()` verifies it in constant time (`subtle.ConstantTimeCompare`). If the stored impersonator no longer exists or their credentials changed while impersonating, `Leave()` clears impersonation keys, logs out the active guard, regenerates the session, and returns `ErrUserNotFound` or `ErrCredentialChanged` instead of leaving the session authenticated as the target. | `manager.go`, `laravelimpersonate/routes.go` |
| Remember-me cookie leakage or silent re-login as impersonator | On `Take`, incoming cookies matching the configured `remember_web` prefix (exact prefix match, never arbitrary substring) are stored in the server-side session and immediately expired in the response via `ForgetCookie`. On `Leave`, the saved cookie is queued back on the response and removed from session. `Clear` also removes any saved remember cookie. Quiet login/logout never rotates stored remember tokens. | `manager.go`, `laravelimpersonate/adapter.go` |
| Password-hash / session fingerprint mismatch or leakage | On `Take`, the impersonator's password-hash session key is cleared or replaced with the target user's hash/fingerprint; on `Leave`, it is restored to the impersonator's hash/fingerprint. In `laravelimpersonate`, `auth.Login` updates Laravel for Go's signed `_auth.web.fingerprint` key alongside the user ID. | `manager.go`, `config.go`, `laravelimpersonate/adapter.go` |
| Open redirect or CRLF header injection in redirects (`take_redirect_to`, `leave_redirect_to`, `back`) | Redirect targets are validated by `ValidateRedirectTarget` / `ValidateRedirectURI`, rejecting external URLs, scheme-relative `//host`, backslashes, and control characters (`\r`, `\n`, `\x00`). `"back"` redirects sanitize `Referer` and session previous URL against the request host/origin via `SanitizeBackURL`, falling back to `"/"`. Native Go fuzz targets exercise redirect, guard-name, and user-ID validators. | `config.go`, `fuzz_test.go`, `laravelimpersonate/routes.go` |
| Bypassing `ProtectFromImpersonation` middleware | `ProtectFromImpersonation` checks `IsImpersonating()` (and detects partial impersonation keys) on every request. Missing session fails closed with HTTP 403. Browser requests redirect safely back (same-origin) or return HTTP 403 when configured; JSON/API requests receive HTTP 403. | `laravelimpersonate/middleware.go` |
| Stale impersonation state after an out-of-band login or logout | `Clear()` removes all impersonation keys (`session_key`, `session_guard`, `session_guard_using`, saved remember cookie, and `laravel-impersonate:leave_redirect_to`). In `laravelimpersonate`, `auth.Logout` invalidates the entire session, and `Clear(r)` / session-consistency helpers clear stale keys on fresh login. | `manager.go`, `laravelimpersonate/impersonate.go` |
| Secret or token disclosure in errors and logs | Sentinel errors contain static descriptions and never include password hashes, remember tokens, session IDs, or cookie values. | `errors.go`, `manager.go`, `laravelimpersonate/routes.go` |

## Assumptions

- The host application uses Laravel for Go's `middleware.StartSession`, `middleware.EncryptCookies` (when `SESSION_DRIVER=cookie`), and `middleware.ValidateCSRFToken` on the `web` middleware group.
- Server-side session stores are protected against tampering by unprivileged clients (and cookie sessions are encrypted with `APP_KEY`).
- Applications implement `CanImpersonate()` and `CanBeImpersonated()` (or configure explicit `Policy` functions) to reflect their authorization rules; this package fails closed when neither is provided.
- Applications using multiple custom guards wire each guard's user lookup and session persistence through the `GuardRegistry` / adapter options.

## Pre-release verification

Before releasing, run the independent `review-port` audit, the independent security review, all conformance and security tests, and the Go fuzz targets over their seed corpora.
