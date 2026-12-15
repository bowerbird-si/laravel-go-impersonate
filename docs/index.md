# laravel-go-impersonate

Go port of [`lab404/laravel-impersonate`](https://github.com/404labfr/laravel-impersonate): session-based user impersonation with policy hooks, guard switching, events, and route protection for Laravel for Go.

The package provides a stdlib-only core manager (`impersonate`), in-memory test fakes (`impersonatetest`), and a Laravel for Go v0.3 adapter (`laravelimpersonate`) with CSRF-protected POST routes, `ProtectFromImpersonation` middleware, typed lifecycle events, and template helpers.

| If you want to… | Read |
| --- | --- |
| Install the package and wire take/leave routes | [Getting started](getting-started.md) |
| Configure session keys, redirects, guards, and policies | [Configuration](configuration.md) |
| Follow end-to-end recipes for audit logs, multi-guard flows, and views | [Cookbook](cookbook.md) |
| Map PHP methods, config keys, routes, and directives to Go | [Migrating from PHP](migrating-from-php.md) |
| Diagnose 403, 405, 404, session, or redirect errors | [Troubleshooting](troubleshooting.md) |
| Review trust boundaries, CSRF hardening, and fail-closed guarantees | [Security](security.md) |

See the [README](../README.md#differences-from-php) for the summary of deliberate differences from the PHP package.

Community package, not affiliated with Laravel.
