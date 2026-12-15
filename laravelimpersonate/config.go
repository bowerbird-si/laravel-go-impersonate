package laravelimpersonate

import (
	"fmt"
	"slices"

	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-impersonate"
)

// GuardFactory constructs a request-scoped [impersonate.Guard] for a named
// guard in multi-guard applications.
type GuardFactory struct {
	// Name is the guard identifier (for example "admin" or "otheruser").
	Name string
	// Build returns the guard bound to r.
	Build func(r *web.Request) impersonate.Guard
}

// Config configures [Package] for a Laravel for Go application.
// Start from [DefaultConfig] or read environment overrides via [ConfigFromEnv].
//
// PHP equivalent: config/laravel-impersonate.php.
type Config[U auth.Authenticatable] struct {
	// SessionKey stores the original impersonator's auth identifier.
	// Environment variable: IMPERSONATE_SESSION_KEY (default "impersonated_by").
	SessionKey string

	// SessionGuard stores the impersonator's original guard name.
	// Environment variable: IMPERSONATE_SESSION_GUARD (default "impersonator_guard").
	SessionGuard string

	// SessionGuardUsing stores the guard name used while impersonating.
	// Environment variable: IMPERSONATE_SESSION_GUARD_USING (default "impersonator_guard_using").
	SessionGuardUsing string

	// DefaultImpersonatorGuard is the default guard when none is supplied.
	// Environment variable: IMPERSONATE_DEFAULT_GUARD (default "web").
	DefaultImpersonatorGuard string

	// TakeRedirectTo is the redirect destination after taking impersonation
	// (a relative URI, named route, or "back").
	// Environment variable: IMPERSONATE_TAKE_REDIRECT_TO (default "/").
	TakeRedirectTo string

	// LeaveRedirectTo is the redirect destination after leaving impersonation
	// (a relative URI, named route, or "back").
	// Environment variable: IMPERSONATE_LEAVE_REDIRECT_TO (default "/").
	LeaveRedirectTo string

	// RememberPrefix is the remember-me cookie name prefix saved during
	// impersonation and restored on leave. The built-in "remember_web" cookie
	// is always isolated in addition to any custom prefix.
	// Environment variable: IMPERSONATE_REMEMBER_PREFIX (default "remember_web").
	RememberPrefix string

	// AllowPasswordlessActors permits actors without an AuthPassword() or
	// CredentialVersionProvider to impersonate. Defaults to false (fail closed).
	AllowPasswordlessActors bool

	// Policy optionally overrides the user model's ImpersonatorPolicy /
	// ImpersonatablePolicy interfaces. When unset, users must implement those
	// interfaces or impersonation fails closed.
	Policy impersonate.Policy

	// Users optionally provides the auth.Users[U] repository for the default
	// "web" guard. When your application registers a custom provider in
	// laravel.Options.Users, pass the same provider here so impersonation
	// resolves accounts through the same filter and table as authentication.
	// When nil, auth.ModelUsers[U]{} is used.
	Users auth.Users[U]

	// GrantStore persists single-use server-side impersonation grants to
	// serialize concurrent Take/Leave transitions and prevent replay.
	// When nil, Package creates an in-process [impersonate.MemoryGrantStore];
	// multi-instance deployments should supply a shared store (Redis/database).
	GrantStore impersonate.GrantStore

	// AdditionalGuards registers extra named guards (in priority order after
	// "web") for multi-guard impersonation.
	AdditionalGuards []GuardFactory

	// InvalidGuards marks guard names whose provider should fail with
	// impersonate.ErrInvalidUserProvider (primarily useful for tests or explicit
	// misconfiguration guards).
	InvalidGuards []string

	// RegisterRoutes automatically registers the CSRF-protected POST take and
	// leave routes on the application's web router during Package.Register.
	// When false (default, matching PHP's explicit Route::impersonate() call),
	// call [Routes] inside your Routes.Web callback.
	RegisterRoutes bool
}

// DefaultConfig returns a [Config] with the exact defaults of
// lab404/laravel-impersonate 1.7.8.
func DefaultConfig[U auth.Authenticatable]() Config[U] {
	core := impersonate.DefaultConfig()
	return Config[U]{
		SessionKey:               core.SessionKey,
		SessionGuard:             core.SessionGuard,
		SessionGuardUsing:        core.SessionGuardUsing,
		DefaultImpersonatorGuard: core.DefaultImpersonatorGuard,
		TakeRedirectTo:           core.TakeRedirectTo,
		LeaveRedirectTo:          core.LeaveRedirectTo,
		RememberPrefix:           core.RememberPrefix,
	}
}

// ConfigFromEnv loads IMPERSONATE_* environment variables on top of [DefaultConfig].
func ConfigFromEnv[U auth.Authenticatable](env *config.Env) Config[U] {
	cfg := DefaultConfig[U]()
	if env == nil {
		return cfg
	}
	cfg.SessionKey = env.String("IMPERSONATE_SESSION_KEY", cfg.SessionKey)
	cfg.SessionGuard = env.String("IMPERSONATE_SESSION_GUARD", cfg.SessionGuard)
	cfg.SessionGuardUsing = env.String("IMPERSONATE_SESSION_GUARD_USING", cfg.SessionGuardUsing)
	cfg.DefaultImpersonatorGuard = env.String("IMPERSONATE_DEFAULT_GUARD", cfg.DefaultImpersonatorGuard)
	cfg.TakeRedirectTo = env.String("IMPERSONATE_TAKE_REDIRECT_TO", cfg.TakeRedirectTo)
	cfg.LeaveRedirectTo = env.String("IMPERSONATE_LEAVE_REDIRECT_TO", cfg.LeaveRedirectTo)
	cfg.RememberPrefix = env.String("IMPERSONATE_REMEMBER_PREFIX", cfg.RememberPrefix)
	return cfg
}

func (c Config[U]) clone() Config[U] {
	c.AdditionalGuards = slices.Clone(c.AdditionalGuards)
	c.InvalidGuards = slices.Clone(c.InvalidGuards)
	return c
}

// ToCoreConfig converts cfg to a framework-free [impersonate.Config].
// For the built-in "web" guard, PasswordHashKeyFunc returns "" because
// go.laravel.com/auth manages the signed "_auth.web.fingerprint" key directly.
// The built-in "remember_web" cookie is always isolated in addition to any
// custom RememberPrefix.
func (c Config[U]) ToCoreConfig() impersonate.Config {
	var extraRemember []string
	if c.RememberPrefix != "" && c.RememberPrefix != impersonate.DefaultRememberPrefix {
		extraRemember = []string{impersonate.DefaultRememberPrefix}
	}
	return impersonate.Config{
		SessionKey:                   c.SessionKey,
		SessionGuard:                 c.SessionGuard,
		SessionGuardUsing:            c.SessionGuardUsing,
		DefaultImpersonatorGuard:     c.DefaultImpersonatorGuard,
		TakeRedirectTo:               c.TakeRedirectTo,
		LeaveRedirectTo:              c.LeaveRedirectTo,
		RememberPrefix:               c.RememberPrefix,
		AdditionalRememberPrefixes:   extraRemember,
		AllowPasswordlessActors:      c.AllowPasswordlessActors,
		RequireSealedRememberCookies: true,
		PasswordHashPrefix:           impersonate.DefaultPasswordHashSessionPrefix,
		PasswordHashKeyFunc: func(guard string) string {
			if guard == impersonate.DefaultImpersonatorGuard {
				return ""
			}
			return impersonate.DefaultPasswordHashSessionPrefix + guard
		},
	}
}

// Validate checks that cfg and all registered custom guard factories are valid.
func (c Config[U]) Validate() error {
	seen := map[string]bool{impersonate.DefaultImpersonatorGuard: true}
	allGuards := []string{c.DefaultImpersonatorGuard}
	for _, g := range c.AdditionalGuards {
		if err := impersonate.ValidateGuardName(g.Name); err != nil {
			return fmt.Errorf("%w: additional guard %q: %v", impersonate.ErrInvalidConfig, g.Name, err)
		}
		if g.Build == nil {
			return fmt.Errorf("%w: additional guard %q has nil Build function", impersonate.ErrInvalidConfig, g.Name)
		}
		if seen[g.Name] {
			return fmt.Errorf("%w: duplicate guard %q", impersonate.ErrInvalidConfig, g.Name)
		}
		seen[g.Name] = true
		allGuards = append(allGuards, g.Name)
	}
	for _, g := range c.InvalidGuards {
		if err := impersonate.ValidateGuardName(g); err != nil {
			return fmt.Errorf("%w: invalid guard %q: %v", impersonate.ErrInvalidConfig, g, err)
		}
		allGuards = append(allGuards, g)
	}
	return c.ToCoreConfig().ValidateForGuards(allGuards...)
}
