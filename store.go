package impersonate

import "context"

// Session abstracts server-side session storage used to persist impersonation
// state across HTTP requests.
type Session interface {
	// Get retrieves the value stored under key, reporting whether it exists.
	Get(key string) (any, bool)

	// Put stores value under key.
	Put(key string, value any)

	// Forget removes each key from the session.
	Forget(keys ...string)

	// Has reports whether key exists and holds a non-nil value.
	Has(key string) bool

	// Regenerate assigns a new session ID and CSRF token while preserving
	// session data. Called on both Take and Leave to prevent session fixation.
	Regenerate() error
}

// RememberCookie holds a saved remember-me cookie name and value while
// impersonation is active.
type RememberCookie struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// CookieJar reads incoming request cookies and queues outgoing cookie updates
// to preserve the impersonator's remember-me cookie across impersonation.
type CookieJar interface {
	// RequestCookies returns the incoming cookie name/value pairs.
	RequestCookies() map[string]string

	// QueueCookie schedules name=value to be sent on the response.
	QueueCookie(name, value string)

	// ForgetCookie schedules an expired cookie for name on the response so the
	// browser does not continue sending the impersonator's remember cookie
	// during impersonation.
	ForgetCookie(name string)
}

// Guard abstracts an authentication guard capable of quiet login and quiet
// logout (mirroring Lab404\Impersonate\Guard\SessionGuard).
type Guard interface {
	// Name returns the guard's configured name (for example "web" or "admin").
	Name() string

	// Check reports whether a user is currently authenticated on this guard.
	Check(ctx context.Context) bool

	// User returns the currently authenticated user on this guard, or nil.
	User(ctx context.Context) User

	// FindUserByID looks up a user by identifier on this guard's provider.
	// Returns (nil, ErrUserNotFound) or (nil, nil) when no user matches.
	FindUserByID(ctx context.Context, id string) (User, error)

	// QuietLogin authenticates user on this guard without rotating remember
	// tokens and without firing standard Login events.
	QuietLogin(ctx context.Context, user User) error

	// QuietLogout logs out this guard without rotating remember tokens and
	// without firing standard Logout events.
	QuietLogout(ctx context.Context) error
}

// GuardRegistry resolves configured authentication guards in declaration order.
type GuardRegistry interface {
	// GuardNames returns configured guard names in priority order (matching
	// array_keys(config('auth.guards')) in PHP).
	GuardNames() []string

	// Guard returns the guard registered under name, or an error wrapping
	// [ErrMissingUserProvider] / [ErrInvalidUserProvider].
	Guard(name string) (Guard, error)
}

// TakeEvent is dispatched when impersonation begins.
// Corresponds to PHP's Lab404\Impersonate\Events\TakeImpersonation.
type TakeEvent struct {
	Impersonator      User
	Impersonated      User
	ImpersonatorGuard string
	ImpersonatedGuard string
}

// LeaveEvent is dispatched when impersonation ends.
// Corresponds to PHP's Lab404\Impersonate\Events\LeaveImpersonation.
type LeaveEvent struct {
	Impersonator      User
	Impersonated      User
	ImpersonatorGuard string
	ImpersonatedGuard string
}

// EventDispatcher receives impersonation lifecycle events.
type EventDispatcher interface {
	DispatchTake(ctx context.Context, event TakeEvent) error
	DispatchLeave(ctx context.Context, event LeaveEvent) error
}
