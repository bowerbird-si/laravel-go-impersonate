# Configuration

Configure session keys, default guards, redirects, custom authorization policies, and additional guards through `IMPERSONATE_*` environment variables or `laravelimpersonate.New` callbacks.

## Environment variables

`laravelimpersonate.New[U]()` reads `IMPERSONATE_*` variables before running any callback you pass to `New`. Invalid settings fail application startup with `impersonate.ErrInvalidConfig`.

| Environment variable | `Config` field | Default | Description |
| --- | --- | --- | --- |
| `IMPERSONATE_SESSION_KEY` | `SessionKey` | `impersonated_by` | Session key storing the original impersonator's user ID. |
| `IMPERSONATE_SESSION_GUARD` | `SessionGuard` | `impersonator_guard` | Session key storing the impersonator's original guard name. |
| `IMPERSONATE_SESSION_GUARD_USING` | `SessionGuardUsing` | `impersonator_guard_using` | Session key storing the active guard used while impersonating. |
| `IMPERSONATE_DEFAULT_GUARD` | `DefaultImpersonatorGuard` | `web` | Guard used when no guard name is supplied to take or lookup calls. |
| `IMPERSONATE_TAKE_REDIRECT_TO` | `TakeRedirectTo` | `/` | Redirect after taking impersonation: a relative path, named route, or `back`. |
| `IMPERSONATE_LEAVE_REDIRECT_TO` | `LeaveRedirectTo` | `/` | Redirect after leaving impersonation: a relative path, named route, or `back`. |
| `IMPERSONATE_REMEMBER_PREFIX` | `RememberPrefix` | `remember_web` | Remember-me cookie prefix saved during impersonation and restored on leave. |

All session keys and `RememberPrefix` must be non-empty, free of whitespace, dots (`.`), and control characters, distinct from one another, and outside reserved Laravel or internal impersonation prefixes (`_auth`, `_old_input`, `_impersonate`, `laravel-impersonate:`, `errors`, `url`, `password_hash_`).

## Session driver and grant store

`laravelimpersonate` requires a server-side session driver (`database`, `redis`, `file`, or `memory`) so session ID regeneration revokes prior session cookies. Applications configured with `SESSION_DRIVER=cookie` fail startup with `impersonate.ErrInvalidConfig`.

By default, `laravelimpersonate` configures an in-process `impersonate.MemoryGrantStore` so each active impersonation grant is single-use and concurrent `Take`/`Leave` requests are serialized. In multi-instance deployments, provide a shared distributed `impersonate.GrantStore` implementation via `cfg.GrantStore`.

## Passwordless actors

By default, `Take` requires the impersonator to expose a non-empty credential version (via `CredentialVersionProvider`, `PasswordHashProvider`, or `AuthPassword()`) so `Leave` can fail closed if the operator's credentials rotate while impersonating. For SSO or passkey-only operators without a local password hash, either implement `CredentialVersionProvider` (returning a session or account credential generation) or opt in explicitly with `cfg.AllowPasswordlessActors = true`.

## Redirect destinations

`TakeRedirectTo` and `LeaveRedirectTo` accept:

- A relative path starting with `/` (for example `/dashboard` or `/admin/users?tab=active`). Scheme-relative paths (`//host`), absolute external URLs, backslashes, and control characters are rejected with `impersonate.ErrInvalidRedirect`.
- A registered Laravel route name (for example `dashboard`), resolved via `urls.Route`.
- The keyword `back`, which redirects to a validated same-origin `Referer`, then the session's previous URL, and finally `/`.

To override the next leave redirect for a single session, call `laravelimpersonate.SetLeaveRedirectTo(r, "/admin/users")`. The value is validated immediately and consumed once on leave.

## Custom authorization callbacks

When your user type cannot implement `CanImpersonate() bool` or `CanBeImpersonated() bool` directly, supply `Policy` callbacks:

```go
laravelimpersonate.New[User](func(cfg *laravelimpersonate.Config[User]) {
	cfg.Policy = impersonate.Policy{
		CanImpersonate: func(_ context.Context, actor impersonate.User) bool {
			u, ok := actor.(User)
			return ok && u.IsAdmin
		},
		CanBeImpersonated: func(_ context.Context, target impersonate.User) bool {
			u, ok := target.(User)
			return ok && !u.IsAdmin
		},
	}
})
```

## Custom user providers and multiple guards

Set `cfg.Users` whenever your application registers a custom `auth.Users[U]` implementation in `laravel.Options.Users` rather than using `auth.ModelUsers[U]{}`. Passing the same provider to both `laravel.Options.Users` and `cfg.Users` ensures `Take`, `Leave`, and `FindUserByID` read from the same backing store as `auth.Session[U]`.

To impersonate across named guards (for example an `admin` guard signing into a `web` user), register `GuardFactory` entries in `cfg.AdditionalGuards`. Each guard implements `impersonate.Guard` (`Name`, `Check`, `User`, `FindUserByID`, `QuietLogin`, `QuietLogout`).

## Automatic route registration

By default, `cfg.RegisterRoutes` is `false` so you control route placement with `laravelimpersonate.Routes[U](route)` in `Routes.Web`. Set `cfg.RegisterRoutes = true` to register both POST routes automatically on the `web` router.
