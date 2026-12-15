# Migrating from PHP

Map `lab404/laravel-impersonate` 1.7.8 configuration keys, routes, manager methods, middleware, events, and Blade directives to `laravel-go-impersonate`.

## API and configuration mapping

| PHP (`lab404/laravel-impersonate` 1.7.8) | Go (`impersonate` / `laravelimpersonate`) |
| --- | --- |
| `config('laravel-impersonate.session_key')` | `Config.SessionKey` / `IMPERSONATE_SESSION_KEY` (`"impersonated_by"`) |
| `config('laravel-impersonate.session_guard')` | `Config.SessionGuard` / `IMPERSONATE_SESSION_GUARD` (`"impersonator_guard"`) |
| `config('laravel-impersonate.session_guard_using')` | `Config.SessionGuardUsing` / `IMPERSONATE_SESSION_GUARD_USING` (`"impersonator_guard_using"`) |
| `config('laravel-impersonate.default_impersonator_guard')` | `Config.DefaultImpersonatorGuard` / `IMPERSONATE_DEFAULT_GUARD` (`"web"`) |
| `config('laravel-impersonate.take_redirect_to')` | `Config.TakeRedirectTo` / `IMPERSONATE_TAKE_REDIRECT_TO` (`"/"`) |
| `config('laravel-impersonate.leave_redirect_to')` | `Config.LeaveRedirectTo` / `IMPERSONATE_LEAVE_REDIRECT_TO` (`"/"`) |
| `ImpersonateServiceProvider` | `laravelimpersonate.New[User]()` in `laravel.Options.Packages` |
| `Route::impersonate()` | `laravelimpersonate.Routes[User](route)` (POST + CSRF) |
| `ImpersonateManager::take($from, $to, $guard)` | `Manager.Take(ctx, from, to, guard)` / `laravelimpersonate.Take[User](r, target)` |
| `ImpersonateManager::leave()` | `Manager.Leave(ctx)` / `laravelimpersonate.Leave[User](r)` |
| `ImpersonateManager::isImpersonating()` | `Manager.IsImpersonating()` / `laravelimpersonate.IsImpersonating(r)` |
| `ImpersonateManager::getImpersonatorId()` | `Manager.ImpersonatorID()` / `laravelimpersonate.ImpersonatorID(r)` |
| `ImpersonateManager::getImpersonator()` | `Manager.Impersonator(ctx)` / `laravelimpersonate.Impersonator[User](r)` |
| `ImpersonateManager::clear()` | `Manager.Clear()` / `laravelimpersonate.Clear(r)` |
| `ProtectFromImpersonation` (`impersonate.protect`) | `laravelimpersonate.ProtectFromImpersonation{}` |
| `TakeImpersonation` / `LeaveImpersonation` | `laravelimpersonate.TakeImpersonation` / `laravelimpersonate.LeaveImpersonation` |
| `MissingUserProvider` / `InvalidUserProvider` | `errors.Is(err, impersonate.ErrMissingUserProvider)` / `impersonate.ErrInvalidUserProvider` |
| `@impersonating` / `@canImpersonate` / `@canBeImpersonated` | `{{if impersonating}}`, `{{if canImpersonate}}`, `{{if canBeImpersonated .User}}` |

## Deliberate differences from PHP

1. **POST + CSRF routes (`routes.http_method`):** Replace `<a href="...">` impersonation links with `<form method="POST">` submissions carrying a CSRF token (`{{csrfField}}` or `X-CSRF-TOKEN` header). Both handlers verify the current session CSRF token directly (rejecting stale or missing tokens even with `Sec-Fetch-Site: same-origin`), and `GET /impersonate/take/{id}` and `GET /impersonate/leave` return HTTP 405 Method Not Allowed with `Cache-Control: no-store`.
2. **Manager-level policy and credential enforcement (`manager.take.policy_enforcement`):** `Manager.Take` loads authoritative actor and target principals from the guard and provider, enforces `CanImpersonate()` and `CanBeImpersonated()`, rejects multi-guard, self, and nested impersonation, regenerates sessions on both take and leave, binds leave to the target, session ID, single-use server-side grant, and actor credential digest (unless `AllowPasswordlessActors` is explicitly enabled), and validates redirects. Refused `canBeImpersonated()` requests in `TakeHandler` return HTTP 403 Forbidden.
3. **Fail-closed policy defaults (`model.can_impersonate`, `model.can_be_impersonated`):** Go fails closed when a user type does not implement `ImpersonatorPolicy` or `ImpersonatablePolicy` (and no custom `Policy` callback is configured), whereas PHP's `Impersonate` trait defaults both hooks to `true`.
4. **Normalized target guard (`manager.get_impersonator_guard_using_name`):** When `guardName` is omitted on `Take`, Go stores `DefaultImpersonatorGuard` (`"web"`) rather than `null` so `Leave` always binds to an explicit guard.
5. **Login and logout clearing (`listener.clear_on_login_logout`):** `go.laravel.com/auth` v0.3.0 does not dispatch `Login` or `Logout` events. `auth.Logout` invalidates the full session automatically (clearing impersonation state), and `Leave` also rejects sessions whose ID changed after an independent login. If your application performs a manual `auth.Login` without logging out first, call `laravelimpersonate.Clear(r)`.
6. **Template helpers instead of Blade directives (`blade.directives`):** Use the `impersonating`, `canImpersonate`, and `canBeImpersonated` `html/template` functions registered automatically by `Package.Register`.

## Before and after

PHP Blade link:

```html
@canImpersonate
    <a href="{{ route('impersonate', $user->id) }}">Impersonate</a>
@endCanImpersonate
```

Go `html/template` POST form:

```html
{{if canImpersonate}}
<form method="POST" action="/impersonate/take/{{.User.ID}}">
	{{csrfField}}
	<button type="submit">Impersonate</button>
</form>
{{end}}
```
