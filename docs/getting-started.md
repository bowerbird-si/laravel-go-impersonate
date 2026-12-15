# Getting started

Install `laravel-go-impersonate`, implement the two policy methods on your user model, register the package, and mount the CSRF-protected POST take and leave routes.

## Prerequisites

- Go 1.27 or newer.
- A Laravel for Go (`go.laravel.com` v0.3.0) application using a server-side session driver (`database`, `redis`, `file`, or `memory`; stateless `SESSION_DRIVER=cookie` is rejected at startup) and the `web` middleware stack (`StartSession`, `EncryptCookies`, `ValidateCSRFToken`, and `auth.Session[User]{}`).

## Installation

```shellscript
go get github.com/bowerbird-si/laravel-go-impersonate
```

## 1. Implement policy hooks on your user model

Every impersonation checks both `CanImpersonate()` on the acting user and `CanBeImpersonated()` on the target user. User types that do not implement these interfaces (and have no custom `impersonate.Policy` callbacks) fail closed.

```go
type User struct {
	ID       string
	Password string
	IsAdmin  bool
}

func (u User) AuthIdentifier() string    { return u.ID }
func (u User) AuthPassword() string      { return u.Password }
func (u User) AuthRememberToken() string { return "" }
func (u User) CanImpersonate() bool      { return u.IsAdmin }
func (u User) CanBeImpersonated() bool   { return !u.IsAdmin }
```

## 2. Register the package and routes

Add `laravelimpersonate.New[User]()` to `laravel.Options.Packages` and mount `laravelimpersonate.Routes[User](route)` inside `Routes.Web`. If you configure a custom user provider in `laravel.Options.Users`, pass the same provider to `cfg.Users` (see [Custom user providers and multiple guards](configuration.md#custom-user-providers-and-multiple-guards)).

```go
package main

import (
	"context"
	"fmt"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-impersonate/laravelimpersonate"
)

func appOptions() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			laravelimpersonate.New[User](func(cfg *laravelimpersonate.Config[User]) {
				cfg.TakeRedirectTo = "/dashboard"
				cfg.LeaveRedirectTo = "/admin/users"
			}),
		},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Web.Append(auth.Session[User]{})
		},
		Listeners: []laravel.Listener{
			laravel.Listen(func(_ context.Context, e laravelimpersonate.TakeImpersonation) error {
				fmt.Printf("impersonate: %s -> %s\n", e.Impersonator.AuthIdentifier(), e.Impersonated.AuthIdentifier())
				return nil
			}),
		},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				laravelimpersonate.Routes[User](route)
				route.Middleware(laravelimpersonate.ProtectFromImpersonation{}).
					Get("/billing", func(*web.Request) *web.Response {
						return web.Text("Billing settings")
					})
			},
		},
	}
}
```

## 3. Submit POST forms with a CSRF token

Built-in routes accept `POST` only and verify the current session CSRF token (Laravel for Go's `view` package provides `{{csrfField}}`, or you can pass `r.Session().Token()` explicitly):

```html
{{if canImpersonate}}
<form method="POST" action="/impersonate/take/{{.Target.ID}}">
	{{csrfField}}
	<button type="submit">Impersonate</button>
</form>
{{end}}

{{if impersonating}}
<form method="POST" action="/impersonate/leave">
	{{csrfField}}
	<button type="submit">Leave impersonation</button>
</form>
{{end}}
```

## Next

- [Configuration](configuration.md) for environment variables, custom redirects, and multi-guard setups.
- [Cookbook](cookbook.md) for audit logging, custom controllers, and testing with `impersonatetest`.
- [Security](security.md) for trust boundaries and fail-closed guarantees.
