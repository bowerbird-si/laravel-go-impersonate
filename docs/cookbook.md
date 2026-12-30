# Cookbook

End-to-end recipes for audit logging, protecting sensitive routes, custom controllers, multi-guard impersonation, and unit testing with `impersonatetest`.

## Record an impersonation audit trail

**Goal:** Write a structured audit log whenever an operator enters or leaves impersonation.

**Setup:** Register `laravel.Listen` handlers for `laravelimpersonate.TakeImpersonation` and `laravelimpersonate.LeaveImpersonation` in `laravel.Options.Listeners`.

```go
Listeners: []laravel.Listener{
	laravel.Listen(func(ctx context.Context, e laravelimpersonate.TakeImpersonation) error {
		slog.InfoContext(ctx, "impersonation started",
			"impersonator_id", e.Impersonator.AuthIdentifier(),
			"impersonated_id", e.Impersonated.AuthIdentifier(),
			"impersonator_guard", e.ImpersonatorGuard,
			"impersonated_guard", e.ImpersonatedGuard,
		)
		return nil
	}),
	laravel.Listen(func(ctx context.Context, e laravelimpersonate.LeaveImpersonation) error {
		targetID := ""
		if e.Impersonated != nil {
			targetID = e.Impersonated.AuthIdentifier()
		}
		slog.InfoContext(ctx, "impersonation ended",
			"impersonator_id", e.Impersonator.AuthIdentifier(),
			"impersonated_id", targetID,
			"impersonator_guard", e.ImpersonatorGuard,
			"impersonated_guard", e.ImpersonatedGuard,
		)
		return nil
	}),
},
```

**How it works and pitfalls:** `e.Impersonated` on `LeaveImpersonation` can be `nil` if the impersonated user was deleted before the operator left impersonation, so guard against `nil` before reading `AuthIdentifier()`. The built-in web guard emits `LoggedIn` during its own switches. The package excludes these calls from automatic cleanup.

## Protect billing and security routes

**Goal:** Prevent impersonating sessions from accessing sensitive account settings while still allowing the account owner to access them directly.

**Setup:** Attach `laravelimpersonate.ProtectFromImpersonation{}` to sensitive routes or groups.

```go
route.Middleware(laravelimpersonate.ProtectFromImpersonation{}).Group(func(r *routing.Router) {
	r.Get("/settings/billing", showBilling)
	r.Post("/settings/password", updatePassword)
})

// Force HTTP 403 even for browser GET requests:
route.Middleware(laravelimpersonate.ProtectFromImpersonation{Abort: true}).
	Get("/settings/security-keys", showSecurityKeys)
```

**How it works and pitfalls:** JSON requests always receive HTTP 403 Forbidden with `Cache-Control: no-store`. Browser requests redirect back to a validated same-origin URL (falling back to `/`) unless `Abort: true` is set. Routes without a session fail closed with HTTP 403.

## Use custom take and leave handlers

**Goal:** Trigger impersonation from an existing admin endpoint and set a dynamic return path before leaving.

**Setup:** Call `laravelimpersonate.TakeByID`, `laravelimpersonate.SetLeaveRedirectTo`, and `laravelimpersonate.Leave` inside `web` routes.

```go
route.Post("/admin/users/{id}/impersonate", func(r *web.Request) *web.Response {
	if err := laravelimpersonate.TakeByID[User](r, r.PathValue("id")); err != nil {
		if errors.Is(err, impersonate.ErrUserNotFound) {
			return web.Fail(&web.Error{Status: http.StatusNotFound, Message: "User not found."})
		}
		return web.Fail(&web.Error{Status: http.StatusForbidden, Message: "Impersonation denied."})
	}
	_ = laravelimpersonate.SetLeaveRedirectTo(r, "/admin/users")
	return web.Redirect("/dashboard").WithHeader("Cache-Control", "no-store")
})
```

**How it works and pitfalls:** `TakeByID` enforces both policy hooks, blocks self and nested impersonation, and regenerates the session ID and CSRF token. The package's web middleware automatically attaches any remember-me cookie updates to the returned response.

## Test impersonation logic without Laravel

**Goal:** Exercise authorization rules, session regeneration, and remember-me handling in fast unit tests using the stdlib-only core package and `impersonatetest`.

```go
ctx := context.Background()
admin := &impersonatetest.User{ID: "1", Name: "Admin", PasswordHash: "hash-admin-1", AllowTake: true, AllowTarget: false}
member := &impersonatetest.User{ID: "2", Name: "Member", PasswordHash: "hash-member-2", AllowTake: false, AllowTarget: true}

webGuard := impersonatetest.NewGuard("web", admin, member)
webGuard.Login(admin)

sess := impersonatetest.NewSession()
mgr, err := impersonate.NewManager(
	impersonate.DefaultConfig(),
	sess,
	impersonatetest.NewGuardRegistry(webGuard),
)
if err != nil {
	t.Fatal(err)
}

if err := mgr.Take(ctx, admin, member, "web"); err != nil {
	t.Fatal(err)
}
if err := mgr.Leave(ctx); err != nil {
	t.Fatal(err)
}
```

**How it works and pitfalls:** `impersonatetest.Session` records `Regenerations`, `ID`, and `CSRFToken` so tests can verify that both `Take` and `Leave` rotate session state.
