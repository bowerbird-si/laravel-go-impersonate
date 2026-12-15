package impersonate

import "context"

// User represents an authenticatable account in the framework-free core.
// Corresponds to Illuminate\Contracts\Auth\Authenticatable in PHP.
type User interface {
	// AuthIdentifier returns the user's unique identifier as a non-empty string.
	AuthIdentifier() string
}

// CredentialVersionProvider is an optional interface for accounts (including
// passwordless or federated accounts) that expose an explicit credential
// version or generation token bound into the impersonation session.
// If implemented and returning a non-empty string, it takes precedence over
// [PasswordHashProvider] for impersonator credential-change verification.
type CredentialVersionProvider interface {
	AuthCredentialVersion() string
}

// PasswordHashProvider is an optional interface implemented by users that
// expose a password hash or signed password fingerprint. When implemented,
// [Manager.Take] and [Manager.Leave] update the per-guard password-hash session
// key and bind the impersonator's credential digest so Leave fails closed if
// the impersonator's password changes while impersonating.
type PasswordHashProvider interface {
	AuthPasswordHash() string
}

// ImpersonatorPolicy reports whether a user is authorized to impersonate other
// users. Corresponds to PHP's Lab404\Impersonate\Models\Impersonate::canImpersonate().
type ImpersonatorPolicy interface {
	CanImpersonate() bool
}

// ImpersonatablePolicy reports whether a user may be impersonated by another
// user. Corresponds to PHP's Lab404\Impersonate\Models\Impersonate::canBeImpersonated().
type ImpersonatablePolicy interface {
	CanBeImpersonated() bool
}

// Policy provides optional callback overrides for impersonation authorization.
// When a callback is nil, [Manager] checks the corresponding interface
// ([ImpersonatorPolicy] or [ImpersonatablePolicy]) on the user and fails closed
// (returns false) if the user does not implement it.
type Policy struct {
	// CanImpersonate reports whether actor is permitted to impersonate others.
	CanImpersonate func(ctx context.Context, actor User) bool

	// CanBeImpersonated reports whether target is permitted to be impersonated.
	CanBeImpersonated func(ctx context.Context, target User) bool
}

func (p Policy) allowImpersonator(ctx context.Context, actor User) bool {
	if actor == nil {
		return false
	}
	if p.CanImpersonate != nil {
		return p.CanImpersonate(ctx, actor)
	}
	if hook, ok := actor.(ImpersonatorPolicy); ok {
		return hook.CanImpersonate()
	}
	// Fail closed when neither custom Policy nor ImpersonatorPolicy is provided.
	return false
}

func (p Policy) allowTarget(ctx context.Context, target User) bool {
	if target == nil {
		return false
	}
	if p.CanBeImpersonated != nil {
		return p.CanBeImpersonated(ctx, target)
	}
	if hook, ok := target.(ImpersonatablePolicy); ok {
		return hook.CanBeImpersonated()
	}
	// Fail closed when neither custom Policy nor ImpersonatablePolicy is provided.
	return false
}
