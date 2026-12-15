package impersonate

import (
	"errors"
	"fmt"
)

// Sentinel errors returned by [Manager] and configuration validation.
// Callers match them with [errors.Is].
var (
	// ErrInvalidConfig reports invalid configuration values (for example empty
	// or colliding session keys, invalid guard names, or unsafe redirects).
	ErrInvalidConfig = errors.New("impersonate: invalid configuration")

	// ErrNoSession reports that no session was attached to the manager or request.
	ErrNoSession = errors.New("impersonate: session is required")

	// ErrUnauthenticated reports that no authenticated impersonator is active
	// on the current guard or that the actor does not match the active session user.
	ErrUnauthenticated = errors.New("impersonate: unauthenticated")

	// ErrCannotImpersonate reports that the actor failed CanImpersonate().
	ErrCannotImpersonate = errors.New("impersonate: actor is not allowed to impersonate")

	// ErrCannotBeImpersonated reports that the target failed CanBeImpersonated().
	ErrCannotBeImpersonated = errors.New("impersonate: target user cannot be impersonated")

	// ErrSelfImpersonation reports an attempt to impersonate the currently
	// authenticated user on the same guard.
	ErrSelfImpersonation = errors.New("impersonate: cannot impersonate yourself")

	// ErrAlreadyImpersonating reports an attempt to start nested impersonation
	// while an impersonation session is already active.
	ErrAlreadyImpersonating = errors.New("impersonate: already impersonating a user")

	// ErrNotImpersonating reports an attempt to leave impersonation when no
	// impersonation session is active.
	ErrNotImpersonating = errors.New("impersonate: not currently impersonating")

	// ErrMissingUserProvider mirrors PHP's Lab404\Impersonate\Exceptions\MissingUserProvider.
	ErrMissingUserProvider = errors.New("impersonate: missing user provider for guard")

	// ErrInvalidUserProvider mirrors PHP's Lab404\Impersonate\Exceptions\InvalidUserProvider.
	ErrInvalidUserProvider = errors.New("impersonate: invalid user provider for guard")

	// ErrUserNotFound mirrors PHP's ModelNotFoundException when FindUserByID
	// cannot find a user on the requested guard.
	ErrUserNotFound = errors.New("impersonate: user not found")

	// ErrInvalidGuard reports a malformed or empty guard name.
	ErrInvalidGuard = errors.New("impersonate: invalid guard name")

	// ErrInvalidUserID reports an empty or malformed user identifier.
	ErrInvalidUserID = errors.New("impersonate: invalid user identifier")

	// ErrInvalidRedirect reports an unsafe or malformed redirect destination.
	ErrInvalidRedirect = errors.New("impersonate: invalid redirect destination")

	// ErrCorruptState reports incomplete or malformed impersonation state in
	// the session (fail closed).
	ErrCorruptState = errors.New("impersonate: corrupt impersonation session state")

	// ErrCredentialChanged reports that the original impersonator's password
	// hash changed while impersonation was active, causing Leave to fail closed.
	ErrCredentialChanged = errors.New("impersonate: impersonator credentials changed")

	// ErrSessionRegenerate reports that session regeneration failed during a
	// Take or Leave transition.
	ErrSessionRegenerate = errors.New("impersonate: session regeneration failed")
)

// GuardError wraps [ErrMissingUserProvider] or [ErrInvalidUserProvider] with
// the offending guard name, mirroring PHP's MissingUserProvider and
// InvalidUserProvider exceptions.
type GuardError struct {
	Kind  error
	Guard string
}

// Error returns PHP's message format ("Missing user provider for guard <name>"
// or "Invalid user provider for guard <name>").
func (e *GuardError) Error() string {
	switch {
	case errors.Is(e.Kind, ErrMissingUserProvider):
		return fmt.Sprintf("Missing user provider for guard %s", e.Guard)
	case errors.Is(e.Kind, ErrInvalidUserProvider):
		return fmt.Sprintf("Invalid user provider for guard %s", e.Guard)
	default:
		return fmt.Sprintf("impersonate: guard %s: %v", e.Guard, e.Kind)
	}
}

// Unwrap returns the underlying sentinel error so [errors.Is] matches.
func (e *GuardError) Unwrap() error {
	return e.Kind
}
