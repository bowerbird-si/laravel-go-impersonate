# Threat model

`laravel-go-impersonate` switches the authenticated user stored in an HTTP session so an authorized operator can act as another user and later return to their own account, porting `lab404/laravel-impersonate` 1.7.8 with security-hardened defaults.

## Trust boundaries

| Trusted | Untrusted |
| --- | --- |
| Application configuration (`impersonate.Config`, `laravelimpersonate.Config`, session keys, guard definitions, redirect defaults) | Incoming HTTP requests: route parameters (`{id}`, `{guardName}`), form bodies, query strings, `Referer` headers, `Sec-Fetch-Site` headers, and cookies |
| Server-side session storage (`session.Session` / `impersonate.Session`, e.g., database, Redis, file, or memory) and server-side `GrantStore` | Client-submitted target user IDs, guard names, CSRF tokens, and caller-constructed user structs passed to `Take` |
| User repository (`Guard.FindUserByID`) and authorization policy hooks (`CanImpersonate`, `CanBeImpersonated`) | Any request claiming to leave impersonation or bypass protected routes |

Adversaries:

- An unprivileged authenticated user attempting horizontal or vertical privilege escalation by invoking take routes or calling `Take` with forged or stale user structs.
- An authorized impersonator attempting nested impersonation (chaining `A -> B -> C` to obscure attribution or reach targets `A` could not reach directly) or self-impersonation.
- A remote third-party site or same-site subdomain attempting cross-site request forgery (CSRF) against take or leave endpoints via `<img>`, links, auto-submitting forms, or replayed pre-transition tokens.
- An attacker who observed or planted a pre-impersonation session ID or CSRF token attempting session fixation across the privilege transition, or replaying a stateless cookie session after regeneration.
- An attacker attempting to forge, replay, or race a `leave` request to authenticate as an arbitrary user, escalate privileges across concurrent requests, or keep impersonation valid after an independent login.
- A malicious link or crafted `Referer` / session redirect override attempting an open redirect or HTTP header injection (`\r\n`).
- An impersonating session (including a session whose fail-closed cleanup failed partway) attempting to access sensitive endpoints guarded by `ProtectFromImpersonation` (for example billing, password changes, or 2FA management).

## Assets

- **Authentication identity integrity:** only an unambiguously authenticated (single-guard), authorized impersonator loaded from the guard/provider may enter impersonation; leaving impersonation restores strictly the original impersonator bound to the active session, target, guard, credential digest, and single-use server-side grant.
- **Authorization boundary:** both `CanImpersonate()` on the authoritative actor and `CanBeImpersonated()` on the provider-loaded target must succeed on every impersonation attempt, failing closed when a user type does not implement the policy hooks.
- **Session and CSRF isolation:** session IDs and CSRF tokens must be regenerated on both `Take` and `Leave` on a server-side session driver (stateless `SESSION_DRIVER=cookie` is rejected at startup in `laravelimpersonate`) so tokens from one identity cannot be reused after a privilege change.
- **Remember-me and password-hash isolation:** all matching remember-me cookies are sealed (encrypted at rest via `CookieSealer` / `crypt.From(r)` in `laravelimpersonate`) when stored in session and expired from the browser during impersonation; remember tokens in user storage are never rotated by quiet switches; password-hash / password-fingerprint session keys track the active identity.
- **Auditability:** `TakeImpersonation` and `LeaveImpersonation` events fire after transitions commit with accurate impersonator, impersonated, and guard metadata (post-commit listener errors return `*EventDispatchError{Committed: true}` rather than disguising a committed switch as a rollback), without firing spurious `Login` or `Logout` events.
- **Route protection:** `ProtectFromImpersonation` denies access whenever any impersonation state (including partial, null-valued, or quarantined state) exists in the session, and fails closed if no session is present.

## Threats and mitigations

| Threat | Mitigation | Where |
| --- | --- | --- |
| Privilege escalation via missing policy checks or forged structs in direct `Take` calls | `Manager.Take` and `TakeByID` load the authoritative actor from the active guard (and provider when resolvable) and load the authoritative target fresh from the target guard's provider. Both `CanImpersonate` and `CanBeImpersonated` are enforced on those authoritative principals; unimplemented interfaces fail closed (`false`). | `user.go`, `manager.go`, `laravelimpersonate/routes.go` |
| Ambiguous multi-guard sessions | `Take` requires exactly one authenticated guard and rejects multi-guard sessions with `ErrMultipleGuardsAuthenticated`. | `manager.go` |
| Self-impersonation and nested impersonation | `Manager.Take` rejects self-impersonation on the same guard (`ErrSelfImpersonation`) and nested impersonation whenever any of the 9 impersonation or quarantine session keys exist (`HasAnyImpersonationState()`, including present-but-nil markers, returning `ErrAlreadyImpersonating`). | `manager.go`, `config.go`, `laravelimpersonate/routes.go` |
| Cross-site request forgery or stale-token replay on take/leave routes | Built-in routes register `POST /impersonate/take/{id}`, `POST /impersonate/take/{id}/{guardName}`, and `POST /impersonate/leave` on the `web` group. `TakeHandler` and `LeaveHandler` additionally verify the current session CSRF token directly (`requireCurrentCSRFToken`) so missing or stale tokens are rejected even when `Sec-Fetch-Site: same-origin` is set. All `/impersonate/` responses (including router 405 and CSRF 403) emit `Cache-Control: no-store`. | `laravelimpersonate/routes.go`, `laravelimpersonate/middleware.go` |
| Session fixation or stateless cookie replay | `Session.Regenerate()` runs on every `Take` and `Leave` before switching auth state. `laravelimpersonate.Package.Register` rejects `SESSION_DRIVER=cookie` (`ErrInvalidConfig`) because stateless cookie sessions cannot revoke prior cookies on regeneration. | `manager.go`, `laravelimpersonate/impersonate.go`, `laravelimpersonate/adapter.go` |
| Arbitrary user takeover, out-of-band login drift, concurrent take/leave races, or stale credential restore on `Leave` | `Leave()` takes no user or guard arguments and verifies all bindings: target user ID (`_impersonate_target_id`), target guard, active session ID (`_impersonate_session_id` via `SessionIDProvider`), constant-time SHA-256 actor credential digest (`_impersonate_actor_credential`, required unless `AllowPasswordlessActors` is explicitly enabled), and atomic single-use server-side grant (`GrantStore`, defaulting to `MemoryGrantStore` in `laravelimpersonate`). Missing, empty, or wrong-type keys never skip checks (`ErrCorruptState`). | `manager.go`, `store.go`, `laravelimpersonate/impersonate.go` |
| Incomplete fail-closed cleanup leaving target authenticated without protection | On failed `Leave` verification, `failClosedCleanup` logs out every authenticated guard (named and registered), calls `SessionInvalidator.Invalidate()` when supported, regenerates the session, and retains `_impersonate_quarantined` if any logout or regeneration fails so `HasAnyImpersonationState()` and `ProtectFromImpersonation` stay engaged. | `manager.go`, `laravelimpersonate/adapter.go`, `laravelimpersonate/middleware.go` |
| Remember-me cookie leakage, multi-cookie drift, or plaintext session exposure | On `Take`, every incoming cookie matching `RememberPrefix` (plus `"remember_web"` in `laravelimpersonate`) is sealed via `CookieSealer` (`crypt.From(r)` in `laravelimpersonate`, even when `SESSION_ENCRYPT=false`) before being stored in session and expired via `ForgetCookie`. Missing cookie queue support when remember cookies are present fails closed (`ErrNoCookieQueue`). On `Leave`, cookies are unsealed and restored; `Clear` deletes saved values. | `manager.go`, `laravelimpersonate/adapter.go` |
| Password-hash / session fingerprint mismatch or stale `auth.User` context | On `Take` and `Leave`, per-guard password-hash keys track the active user. In `laravelimpersonate`, `webGuard.QuietLogout` updates the request context with `auth.WithUser[U](ctx, nil)` so listeners and handlers immediately see guest on cross-guard `web -> custom` switches, and `webGuard.QuietLogin` updates `_auth.web.fingerprint` via `auth.Login`. | `manager.go`, `laravelimpersonate/adapter.go` |
| Session key namespace collision | `Config.Validate()` rejects dotted keys (`.`), control characters, whitespace, collisions among all configured/internal keys, and reserved Laravel/auth prefixes (`_auth`, `_old_input`, `_impersonate`, `laravel-impersonate:`, `errors`, `url`, `password_hash_`). | `config.go` |
| Open redirect or CRLF header injection | Redirect targets are validated by `ValidateRedirectTarget` / `ValidateRedirectURI`, rejecting external URLs, scheme-relative `//host`, backslashes, and control characters (`\r`, `\n`, `\x00`). `"back"` redirects sanitize `Referer` and session previous URL against the request host via `SanitizeBackURL`. Four native Go fuzz targets exercise redirect, guard-name, and user-ID validators. | `config.go`, `fuzz_test.go`, `laravelimpersonate/routes.go` |
| Secret or token disclosure in errors and logs | Sentinel errors contain static descriptions and never include password hashes, remember tokens, session IDs, or cookie values. HTTP handlers return generic status messages rather than raw provider error strings. | `errors.go`, `manager.go`, `laravelimpersonate/routes.go` |

## Assumptions

- The host application uses Laravel for Go's `middleware.StartSession` with a server-side session driver (`database`, `redis`, `file`, or `memory`), `middleware.EncryptCookies`, `middleware.ValidateCSRFToken`, and `auth.Session[U]{}` on the `web` middleware group.
- Multi-instance deployments configure a shared server-side `impersonate.GrantStore` (via `laravelimpersonate.Config.GrantStore` or `impersonate.WithGrantStore`) in addition to shared server-side sessions so single-use grant consumption is atomic across instances.
- Applications implement `CanImpersonate()` and `CanBeImpersonated()` (or configure explicit `Policy` functions) to reflect their authorization rules; this package fails closed when neither is provided.
- Applications using multiple custom guards wire each guard's user lookup and session persistence through `GuardRegistry` / `Config.AdditionalGuards`.

## Pre-release verification

Before releasing, run the independent `review-port` audit, the independent security review, all conformance and security tests, and the Go fuzz targets over their seed corpora.
