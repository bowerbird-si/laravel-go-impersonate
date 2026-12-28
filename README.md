# laravel-go-impersonate

<!-- kit:badges -->
[![CI](https://img.shields.io/github/actions/workflow/status/bowerbird-si/laravel-go-impersonate/ci.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=CI)](https://github.com/bowerbird-si/laravel-go-impersonate/actions/workflows/ci.yml) [![status: alpha](https://img.shields.io/badge/status-alpha-orange?style=flat)](#status-and-licence) [![Go reference](https://img.shields.io/badge/pkg.go.dev-reference-blue?style=flat&logo=go)](https://pkg.go.dev/github.com/bowerbird-si/laravel-go-impersonate) [![docs](https://img.shields.io/badge/docs-guide-blue?style=flat&logo=readthedocs)](https://oss.bowerbird.si/go-impersonate/) [![PHP parity: full](https://img.shields.io/badge/parity-full%20%C2%B7%2054%20fixtures-brightgreen?style=flat&logo=php)](#php-parity) [![Go 1.27](https://img.shields.io/badge/Go-1.27-blue?style=flat&logo=go)](#compatibility) [![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue?style=flat)](LICENSE) [![Discord](https://img.shields.io/badge/community-Discord-5865F2?style=flat&logo=discord)](https://bowerbird.si/community)
<!-- /kit:badges -->

Go port of [`lab404/laravel-impersonate`](https://github.com/404labfr/laravel-impersonate): user impersonation with policy hooks, guard switching, events and route protection.

It provides a stdlib-only core manager (`impersonate`), in-memory test fakes (`impersonatetest`), and a Laravel for Go v0.4 adapter (`laravelimpersonate`), tested against fixtures that PHP itself generates.

## Quick start

```sh
go get github.com/bowerbird-si/laravel-go-impersonate
```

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

The same setup is compiled in [`laravelimpersonate/example_test.go`](laravelimpersonate/example_test.go) (pass `laravel.Options` to `laravel.New` in `main` and submit `POST` forms with a CSRF token to `/impersonate/take/{id}` and `/impersonate/leave`). A standalone core manager example that runs in CI is in [`example_test.go`](example_test.go).

## PHP parity

<!-- kit:parity -->
Follows [lab404/laravel-impersonate](https://github.com/404labfr/laravel-impersonate) 1.7.8 (commit `0008a39da891`).

| Parity level | Abilities | Covered | Diverged | Planned | PHP fixtures | Last verified |
| --- | --- | --- | --- | --- | --- | --- |
| full | 42 | 33 | 9 | 0 | 54 | 2026-12-15 |

Every ability is listed in [`parity.toml`](https://github.com/bowerbird-si/laravel-go-impersonate/blob/main/parity.toml), with the tests that cover it or the reason it differs.
<!-- /kit:parity -->

## Differences from PHP

- **`routes.http_method`:** Built-in routes register `POST /impersonate/take/{id}/{guardName?}` and `POST /impersonate/leave` with explicit session CSRF token verification (in addition to `ValidateCSRFToken`) and `Cache-Control: no-store`, rather than `GET` routes, preventing cross-site requests, link prefetches, and stale tokens from triggering identity switches.
- **`controller.take`:** `TakeHandler` mirrors `ImpersonateController::take()` for authorized transitions, self/nested refusal, missing targets, and redirect overrides, but returns HTTP 403 Forbidden (rather than a 302 redirect back) when `CanBeImpersonated()` refuses the target.
- **`manager.take.policy_enforcement`:** `Manager.Take` reloads the authoritative actor and target from their guard providers (failing closed on deleted/errored/mismatched lookups), enforces `CanImpersonate()` and `CanBeImpersonated()`, rejects multi-guard, self, and nested impersonation, regenerates sessions on both take and leave, binds leave to target, guard, session ID, single-use server-side grant, and mandatory actor credential digest (unless `AllowPasswordlessActors` is explicitly enabled), and validates redirects.
- **`model.can_impersonate` & `model.can_be_impersonated`:** Go fails closed when a user type does not implement `ImpersonatorPolicy` or `ImpersonatablePolicy` (and no `Policy` callback is configured), whereas PHP's `Impersonate` trait defaults both methods to `true`.
- **`helper.can_be_impersonated`:** Compares both `AuthIdentifier` and concrete Go model type to block self-impersonation (matching PHP's `isNot()` across distinct model types); two separate guards sharing the same Go user struct type cannot be distinguished by model table alone in the helper.
- **`manager.get_impersonator_guard_using_name`:** When `guardName` is omitted on `Take`, Go normalizes the stored guard-using session key to `DefaultImpersonatorGuard` (`"web"`) instead of storing `null`, so `Leave` always binds to an explicit target guard.
- **`listener.clear_on_login_logout`:** `laravelimpersonate` does not automatically subscribe to `go.laravel.com/auth`'s `auth.LoggedIn[U]` or `auth.LoggedOut[U]` events. `auth.Logout` invalidates the full session automatically (clearing impersonation keys), `laravelimpersonate` serializes concurrent requests per session cookie and revokes grants on session rotation, and `Leave` rejects sessions whose ID changed after an independent login; call `laravelimpersonate.Clear(r)` on custom login switches.
- **`blade.directives`:** Laravel for Go renders `html/template` views rather than PHP Blade; `Package.Register` provides the equivalent `impersonating`, `canImpersonate`, and `canBeImpersonated` template functions via `app.ViewFuncs`.

## Installation and configuration

See the [guide](docs/index.md).

## Compatibility

<!-- kit:compatibility -->
| Module | Framework | Lowest supported | Latest tested | Go |
| --- | --- | --- | --- | --- |
| `github.com/bowerbird-si/laravel-go-impersonate` | `go.laravel.com` v0.7.0 | v0.7.0 | v0.7.0 | 1.27 |
<!-- /kit:compatibility -->

<!-- kit:counts -->
33 tests · 54 PHP fixtures · 4 fuzz targets (counted by `kit readme`)
<!-- /kit:counts -->

<!-- kit:related -->
## Related packages

- [`laravel-rust-impersonate`](https://github.com/bowerbird-si/laravel-rust-impersonate): the Rust version of this package.
<!-- /kit:related -->

## Contributing

Issues and pull requests are welcome, of any size: bug reports, failing test cases, docs fixes, new
features. Contributions written with AI coding agents are welcome too; please say what you checked. Run
`scripts/kit ci` before opening a pull request, and see [CONTRIBUTING.md](CONTRIBUTING.md). If you aren't
sure, open an issue first.

## Credits

Based on [lab404/laravel-impersonate](https://github.com/404labfr/laravel-impersonate). Its licence notice is in [NOTICE](NOTICE).

## Status and licence

Maintenance status: active.

<!-- kit:licence -->
Licence: [MIT](LICENSE).
<!-- /kit:licence -->

Community package, not affiliated with Laravel.
