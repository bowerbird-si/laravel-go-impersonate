package impersonate

import (
	"context"
	"sync"
	"time"
)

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

// SessionExister is an optional interface implemented by [Session] backends
// that distinguish present-but-nil keys from absent keys (such as
// go.laravel.com/session.Session).
type SessionExister interface {
	Exists(key string) bool
}

// SessionIDProvider is an optional interface implemented by [Session] backends
// that expose the current session ID. When implemented, [Manager] binds
// impersonation restoration authority to the exact session ID produced by
// Take's Regenerate() call so an independent login cannot inherit restoration.
type SessionIDProvider interface {
	ID() string
}

// SessionInvalidator is an optional interface implemented by [Session] backends
// that can invalidate the entire session (clearing all keys and rotating ID
// and CSRF token) during fail-closed cleanup.
type SessionInvalidator interface {
	Invalidate() error
}

// RememberCookie holds a saved remember-me cookie name and value while
// impersonation is active.
type RememberCookie struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// CookieSealer encrypts and authenticates saved remember-me cookie values at
// rest before they are written to session storage.
type CookieSealer interface {
	Seal(plaintext string) (string, error)
	Open(ciphertext string) (string, bool)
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

// CookieQueueChecker is an optional interface implemented by [CookieJar]
// adapters that can report whether outgoing cookies will actually be flushed to
// the HTTP response. When false and incoming remember cookies are present,
// [Manager.Take] fails closed with [ErrNoCookieQueue].
type CookieQueueChecker interface {
	HasCookieQueue() bool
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

// Grant represents a single-use server-side restoration authority for one
// impersonation transition. Storing grants server-side prevents replay after
// Leave and serializes concurrent Take/Leave races.
type Grant struct {
	Token             string
	SourceSessionID   string
	SessionID         string
	ImpersonatorID    string
	ImpersonatorGuard string
	TargetID          string
	TargetGuard       string
	ActorCredDigest   string
}

// GrantStore persists single-use impersonation grants server-side.
// Implementations must make [GrantStore.ClaimSourceSession] and
// [GrantStore.Consume] atomic so concurrent Take or Leave requests cannot
// complete the same transition twice.
type GrantStore interface {
	// ClaimSourceSession atomically claims sourceSessionID for an in-flight
	// Take transition, returning false if another Take already claimed it.
	ClaimSourceSession(ctx context.Context, sourceSessionID string) (bool, error)

	// ReleaseSourceSession releases a claimed sourceSessionID if Take fails
	// before committing.
	ReleaseSourceSession(ctx context.Context, sourceSessionID string) error

	// Create persists grant under grant.Token.
	Create(ctx context.Context, grant Grant) error

	// Consume atomically removes and returns the grant for token (single-use).
	Consume(ctx context.Context, token string) (Grant, bool, error)

	// Delete revokes any active grant for token.
	Delete(ctx context.Context, token string) error
}

// SessionRevoker is an optional extension of [GrantStore] that revokes any
// active impersonation grant bound to a session ID when an independent login
// or logout invalidates or rotates that session.
type SessionRevoker interface {
	RevokeSession(ctx context.Context, sessionID string) error
}

const (
	defaultMemoryGrantTTL   = 24 * time.Hour
	defaultMemoryClaimTTL   = 24 * time.Hour
	defaultMemoryMaxEntries = 100_000
)

type storedGrant struct {
	grant     Grant
	expiresAt time.Time
}

// MemoryGrantStoreOption customizes retention limits for [MemoryGrantStore].
type MemoryGrantStoreOption func(*MemoryGrantStore)

// WithGrantTTL sets how long an active grant remains valid before expiring.
func WithGrantTTL(d time.Duration) MemoryGrantStoreOption {
	return func(s *MemoryGrantStore) {
		if d > 0 {
			s.grantTTL = d
		}
	}
}

// WithClaimTTL sets how long retired source-session claims and revocations are
// retained to reject in-flight duplicate requests before being pruned.
func WithClaimTTL(d time.Duration) MemoryGrantStoreOption {
	return func(s *MemoryGrantStore) {
		if d > 0 {
			s.claimTTL = d
		}
	}
}

// WithMaxEntries bounds the number of retained records in each map of
// [MemoryGrantStore] so long-running processes cannot grow unboundedly.
func WithMaxEntries(n int) MemoryGrantStoreOption {
	return func(s *MemoryGrantStore) {
		if n > 0 {
			s.maxEntries = n
		}
	}
}

// WithClock overrides the time source used by [MemoryGrantStore] (for tests).
func WithClock(now func() time.Time) MemoryGrantStoreOption {
	return func(s *MemoryGrantStore) {
		if now != nil {
			s.now = now
		}
	}
}

// MemoryGrantStore is a concurrent-safe, bounded in-memory [GrantStore] and
// [SessionRevoker] suitable for single-process applications and tests.
// Multi-instance deployments should provide a shared store (for example backed
// by Redis or a database).
type MemoryGrantStore struct {
	mu         sync.Mutex
	grants     map[string]storedGrant
	claimed    map[string]time.Time
	revoked    map[string]time.Time
	grantTTL   time.Duration
	claimTTL   time.Duration
	maxEntries int
	now        func() time.Time
}

// NewMemoryGrantStore constructs an initialized [MemoryGrantStore] with bounded
// retention defaults (24h TTL, 100,000 max entries per table).
func NewMemoryGrantStore(opts ...MemoryGrantStoreOption) *MemoryGrantStore {
	s := &MemoryGrantStore{
		grants:     map[string]storedGrant{},
		claimed:    map[string]time.Time{},
		revoked:    map[string]time.Time{},
		grantTTL:   defaultMemoryGrantTTL,
		claimTTL:   defaultMemoryClaimTTL,
		maxEntries: defaultMemoryMaxEntries,
		now:        time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

// Stats returns the current counts of active grants, source-session claims, and
// session revocations after pruning expired entries.
func (s *MemoryGrantStore) Stats() (grants, claims, revoked int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(s.now())
	return len(s.grants), len(s.claimed), len(s.revoked)
}

func (s *MemoryGrantStore) pruneLocked(now time.Time) {
	for tok, sg := range s.grants {
		if !now.Before(sg.expiresAt) {
			delete(s.grants, tok)
		}
	}
	for id, exp := range s.claimed {
		if !now.Before(exp) {
			delete(s.claimed, id)
		}
	}
	for id, exp := range s.revoked {
		if !now.Before(exp) {
			delete(s.revoked, id)
		}
	}
}

func evictOldestTime(m map[string]time.Time, max int) {
	for len(m) >= max && len(m) > 0 {
		var oldestKey string
		var oldest time.Time
		first := true
		for k, v := range m {
			if first || v.Before(oldest) {
				oldestKey = k
				oldest = v
				first = false
			}
		}
		delete(m, oldestKey)
	}
}

func evictOldestGrant(m map[string]storedGrant, max int) {
	for len(m) >= max && len(m) > 0 {
		var oldestKey string
		var oldest time.Time
		first := true
		for k, v := range m {
			if first || v.expiresAt.Before(oldest) {
				oldestKey = k
				oldest = v.expiresAt
				first = false
			}
		}
		delete(m, oldestKey)
	}
}

// ClaimSourceSession atomically claims sourceSessionID if unclaimed.
// An empty sourceSessionID is rejected with [ErrCorruptState].
func (s *MemoryGrantStore) ClaimSourceSession(_ context.Context, sourceSessionID string) (bool, error) {
	if sourceSessionID == "" {
		return false, ErrCorruptState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.pruneLocked(now)
	if exp, exists := s.claimed[sourceSessionID]; exists && now.Before(exp) {
		return false, nil
	}
	if exp, isRevoked := s.revoked[sourceSessionID]; isRevoked && now.Before(exp) {
		return false, nil
	}
	evictOldestTime(s.claimed, s.maxEntries)
	s.claimed[sourceSessionID] = now.Add(s.claimTTL)
	return true, nil
}

// ReleaseSourceSession releases sourceSessionID after a failed Take.
func (s *MemoryGrantStore) ReleaseSourceSession(_ context.Context, sourceSessionID string) error {
	if sourceSessionID == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.claimed, sourceSessionID)
	return nil
}

// Create stores grant under grant.Token with a bounded expiration.
func (s *MemoryGrantStore) Create(_ context.Context, grant Grant) error {
	if grant.Token == "" || grant.SessionID == "" {
		return ErrCorruptState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.pruneLocked(now)
	if exp, isRevoked := s.revoked[grant.SessionID]; isRevoked && now.Before(exp) {
		return ErrCorruptState
	}
	evictOldestGrant(s.grants, s.maxEntries)
	s.grants[grant.Token] = storedGrant{
		grant:     grant,
		expiresAt: now.Add(s.grantTTL),
	}
	return nil
}

// Consume atomically deletes and returns the grant for token if unexpired and
// not revoked.
func (s *MemoryGrantStore) Consume(_ context.Context, token string) (Grant, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.pruneLocked(now)
	sg, ok := s.grants[token]
	if !ok {
		return Grant{}, false, nil
	}
	delete(s.grants, token)
	if !now.Before(sg.expiresAt) {
		return Grant{}, false, nil
	}
	if exp, isRevoked := s.revoked[sg.grant.SessionID]; isRevoked && now.Before(exp) {
		return Grant{}, false, nil
	}
	return sg.grant, true, nil
}

// Delete removes any grant stored under token.
func (s *MemoryGrantStore) Delete(_ context.Context, token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.pruneLocked(now)
	delete(s.grants, token)
	return nil
}

// RevokeSession invalidates any active impersonation grant bound to sessionID
// and records a bounded revocation tombstone so concurrent or stale Leave
// attempts cannot restore an actor after an independent login or logout.
func (s *MemoryGrantStore) RevokeSession(_ context.Context, sessionID string) error {
	if sessionID == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.pruneLocked(now)
	for tok, sg := range s.grants {
		if sg.grant.SessionID == sessionID || sg.grant.SourceSessionID == sessionID {
			delete(s.grants, tok)
		}
	}
	evictOldestTime(s.revoked, s.maxEntries)
	s.revoked[sessionID] = now.Add(s.claimTTL)
	return nil
}
