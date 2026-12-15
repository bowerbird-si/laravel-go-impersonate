package impersonate

import (
	"errors"
	"fmt"
)

// Sentinel errors returned by [Manager] and configuration validation.
// Callers match them with [errors.Is].
var (
	// ErrInvalidConfig reports invalid configuration values (for example empty,
	// reserved, dotted, or colliding session keys, invalid guard names, or
	// unsafe redirects).
	ErrInvalidConfig = errors.New("impersonate: invalid configuration")

	// ErrNoSession reports that no session was attached to the manager or request.
	ErrNoSession = errors.New("impersonate: session is required")

	// ErrUnauthenticated reports that no authenticated impersonator is active
	// on the current guard or that the actor does not match the active session user.
	ErrUnauthenticated = errors.New("impersonate: unauthenticated")

	// ErrMultipleGuardsAuthenticated reports that more than one authentication
	// guard is simultaneously authenticated, making impersonation ambiguous.
	ErrMultipleGuardsAuthenticated = errors.New("impersonate: multiple authentication guards are simultaneously active")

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

	// ErrCorruptState reports incomplete, tampered, replayed, or mismatched
	// impersonation state in the session (fail closed).
	ErrCorruptState = errors.New("impersonate: corrupt impersonation session state")

	// ErrMissingCredential reports that the acting impersonator has no password
	// hash or credential version and AllowPasswordlessActors is false.
	ErrMissingCredential = errors.New("impersonate: impersonator credential version is required")

	// ErrCredentialChanged reports that the original impersonator's password
	// hash or credential version changed while impersonation was active,
	// causing Leave to fail closed.
	ErrCredentialChanged = errors.New("impersonate: impersonator credentials changed")

	// ErrSessionRegenerate reports that session regeneration failed during a
	// Take or Leave transition.
	ErrSessionRegenerate = errors.New("impersonate: session regeneration failed")

	// ErrNoCookieQueue reports that a remember-me cookie must be isolated on
	// Take, but no working response cookie queue is attached.
	ErrNoCookieQueue = errors.New("impersonate: response cookie queue is required to isolate remember-me cookies")

	// ErrRememberSealRequired reports that RequireSealedRememberCookies is
	// enabled, a remember-me cookie must be stored in session, and no working
	// CookieSealer is configured.
	ErrRememberSealRequired = errors.New("impersonate: cookie sealer is required to store remember-me cookies")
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

// EventDispatchError reports that an identity transition (Take or Leave)
// committed successfully, but dispatching its lifecycle event returned Cause.
// Callers inspect this type with [errors.As] to avoid treating a committed
// identity switch as rolled back.
type EventDispatchError struct {
	// Event is "TakeImpersonation" or "LeaveImpersonation".
	Event string
	// Committed is always true when returned by Manager.Take or Manager.Leave.
	Committed bool
	// Cause is the underlying listener error.
	Cause error
}

// Error describes the post-commit event dispatch failure.
func (e *EventDispatchError) Error() string {
	return fmt.Sprintf("impersonate: %s committed, but event dispatch failed: %v", e.Event, e.Cause)
}

// Unwrap returns the underlying listener error.
func (e *EventDispatchError) Unwrap() error {
	return e.Cause
}
