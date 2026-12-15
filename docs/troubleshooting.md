# Troubleshooting

Diagnose common HTTP status codes, sentinel errors, session mismatches, and startup validation failures in `laravel-go-impersonate`.

## HTTP 405 Method Not Allowed on take or leave

- **Cause:** A link or client sent `GET /impersonate/take/{id}` or `GET /impersonate/leave`.
- **Fix:** Submit a `POST` request with a valid CSRF token (`_token` form field or `X-CSRF-TOKEN` header).

## HTTP 403 Forbidden with `X-Csrf-Error: token-mismatch`

- **Cause:** The request omitted the CSRF token, or reused the CSRF token from before `Take` or `Leave`. Both transitions regenerate the session ID and CSRF token.
- **Fix:** Read the fresh CSRF token after each take or leave transition before submitting the next state-changing request.

## HTTP 403 Forbidden (`ErrCannotImpersonate` or `ErrCannotBeImpersonated`)

- **Cause:** Your user struct does not implement `CanImpersonate() bool` or `CanBeImpersonated() bool` (with value receivers), one of the hooks returned `false`, or no custom `impersonate.Policy` was configured.
- **Fix:** Implement both `CanImpersonate() bool` and `CanBeImpersonated() bool` with value receivers on your `auth.Authenticatable` model, or configure `cfg.Policy` in `laravelimpersonate.New`.

## HTTP 403 Forbidden on `Take` (`ErrSelfImpersonation` or `ErrAlreadyImpersonating`)

- **Cause:** The actor attempted to impersonate their own account on the same guard, or the session is already impersonating another user (nested impersonation is blocked).
- **Fix:** Leave the current impersonation with `POST /impersonate/leave` before impersonating another user.

## HTTP 403 Forbidden and logged out on `Leave` (`ErrCredentialChanged`, `ErrUserNotFound`, or `ErrCorruptState`)

- **Cause:** The original impersonator's password hash changed while impersonation was active, the impersonator's account was removed, an independent login regenerated the session ID, the single-use grant was already consumed, or session impersonation keys were incomplete.
- **Fix:** This is fail-closed behaviour. Sign in again as the operator account.

## `Take` returns `ErrMissingCredential` or `ErrMultipleGuardsAuthenticated`

- **Cause:** `ErrMissingCredential` means the acting user has no password hash or `CredentialVersionProvider` value and `AllowPasswordlessActors` is `false`. `ErrMultipleGuardsAuthenticated` means more than one configured guard is simultaneously authenticated in the same session.
- **Fix:** Ensure operators expose a credential version (via `AuthPassword()`, `PasswordHashProvider`, or `CredentialVersionProvider`) or opt in explicitly with `cfg.AllowPasswordlessActors = true` for passwordless accounts. Log out extra guards before calling `Take`.

## Startup fails with `impersonate: invalid configuration`

- **Cause:** `SESSION_DRIVER=cookie` is configured (stateless cookie sessions cannot revoke prior cookies on session regeneration), two configured session keys collide or use dots/reserved prefixes, a guard name contains invalid characters, or `IMPERSONATE_TAKE_REDIRECT_TO` / `IMPERSONATE_LEAVE_REDIRECT_TO` points to an external URL or scheme-relative path (`//host`).
- **Fix:** Use a server-side session driver (`database`, `redis`, `file`, or `memory`), distinct non-empty session keys outside reserved prefixes, valid ASCII guard names, and relative paths starting with `/`, registered route names, or `back`.

## `ProtectFromImpersonation` returns 403 even when not impersonating

- **Cause:** The route is mounted under `Routes.Bare` or `Routes.API` without `middleware.StartSession`.
- **Fix:** Mount `ProtectFromImpersonation` only on routes running inside `StartSession` (`Routes.Web`).
