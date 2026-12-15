// Package impersonatetest provides in-memory fakes for testing code built on
// github.com/bowerbird-si/laravel-go-impersonate without a framework or
// database. It imports only the Go standard library and the root impersonate
// package.
package impersonatetest

import (
	"context"
	"fmt"
	"maps"
	"sync"

	"github.com/bowerbird-si/laravel-go-impersonate"
)

// User is a synthetic test account implementing [impersonate.User],
// [impersonate.PasswordHashProvider], [impersonate.ImpersonatorPolicy], and
// [impersonate.ImpersonatablePolicy].
type User struct {
	ID            string
	Name          string
	PasswordHash  string
	RememberToken string
	AllowTake     bool
	AllowTarget   bool
}

// AuthIdentifier returns the user's unique identifier.
func (u *User) AuthIdentifier() string { return u.ID }

// AuthPasswordHash returns the user's password hash or fingerprint.
func (u *User) AuthPasswordHash() string { return u.PasswordHash }

// CanImpersonate reports whether this synthetic user may impersonate others.
func (u *User) CanImpersonate() bool { return u.AllowTake }

// CanBeImpersonated reports whether this synthetic user may be impersonated.
func (u *User) CanBeImpersonated() bool { return u.AllowTarget }

// Session is an in-memory [impersonate.Session] that implements
// [impersonate.SessionExister], [impersonate.SessionIDProvider], and
// [impersonate.SessionInvalidator], tracking session ID and CSRF token
// regenerations for assertions.
type Session struct {
	mu            sync.Mutex
	SessionID     string
	CSRFToken     string
	Regenerations int
	Invalidations int
	RegenerateErr error
	InvalidateErr error
	data          map[string]any
}

// NewSession creates an initialized in-memory session with deterministic IDs.
func NewSession() *Session {
	return &Session{
		SessionID: "sess-0",
		CSRFToken: "csrf-0",
		data:      map[string]any{},
	}
}

// ID returns the current session identifier.
func (s *Session) ID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.SessionID
}

// Get reads key from the session.
func (s *Session) Get(key string) (any, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.data[key]
	return v, ok
}

// Put stores value under key in the session.
func (s *Session) Put(key string, value any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data == nil {
		s.data = map[string]any{}
	}
	s.data[key] = value
}

// Forget removes keys from the session.
func (s *Session) Forget(keys ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range keys {
		delete(s.data, k)
	}
}

// Has reports whether key exists with a non-nil value.
func (s *Session) Has(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.data[key]
	return ok && v != nil
}

// Exists reports whether key is present in the session, even if its value is nil.
func (s *Session) Exists(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.data[key]
	return ok
}

// Regenerate advances the session ID and CSRF token unless RegenerateErr is set.
func (s *Session) Regenerate() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.RegenerateErr != nil {
		return s.RegenerateErr
	}
	s.Regenerations++
	s.SessionID = fmt.Sprintf("sess-%d", s.Regenerations)
	s.CSRFToken = fmt.Sprintf("csrf-%d", s.Regenerations)
	return nil
}

// Invalidate clears all session data and rotates the session ID and CSRF token.
func (s *Session) Invalidate() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.InvalidateErr != nil {
		return s.InvalidateErr
	}
	s.Invalidations++
	s.Regenerations++
	s.SessionID = fmt.Sprintf("sess-%d", s.Regenerations)
	s.CSRFToken = fmt.Sprintf("csrf-%d", s.Regenerations)
	s.data = map[string]any{}
	return nil
}

// All returns a shallow copy of all session data.
func (s *Session) All() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.data)
}

// CookieJar is an in-memory [impersonate.CookieJar].
type CookieJar struct {
	mu        sync.Mutex
	Incoming  map[string]string
	Queued    map[string]string
	Forgotten []string
}

// NewCookieJar creates a CookieJar with optional incoming cookies.
func NewCookieJar(incoming map[string]string) *CookieJar {
	c := &CookieJar{
		Incoming: map[string]string{},
		Queued:   map[string]string{},
	}
	maps.Copy(c.Incoming, incoming)
	return c
}

// RequestCookies returns a copy of incoming request cookies.
func (c *CookieJar) RequestCookies() map[string]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.Incoming)
}

// QueueCookie records an outgoing cookie value.
func (c *CookieJar) QueueCookie(name, value string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.Queued == nil {
		c.Queued = map[string]string{}
	}
	c.Queued[name] = value
}

// ForgetCookie records that name should be expired on the response.
func (c *CookieJar) ForgetCookie(name string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.Forgotten = append(c.Forgotten, name)
	delete(c.Queued, name)
}

// Guard is an in-memory [impersonate.Guard] for unit tests and examples.
type Guard struct {
	mu             sync.Mutex
	name           string
	users          map[string]impersonate.User
	current        impersonate.User
	QuietLogins    int
	QuietLogouts   int
	StandardLogins int
	StandardLogout int
	LoginErr       error
	LogoutErr      error
}

// NewGuard constructs an in-memory guard populated with users.
func NewGuard(name string, users ...impersonate.User) *Guard {
	g := &Guard{
		name:  name,
		users: map[string]impersonate.User{},
	}
	for _, u := range users {
		if u != nil {
			g.users[u.AuthIdentifier()] = u
		}
	}
	return g
}

// Name returns the guard's name.
func (g *Guard) Name() string { return g.name }

// Check reports whether a user is logged in on this guard.
func (g *Guard) Check(_ context.Context) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.current != nil
}

// User returns the currently authenticated user, or nil.
func (g *Guard) User(_ context.Context) impersonate.User {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.current
}

// Login sets the currently authenticated user (simulating a standard login).
func (g *Guard) Login(u impersonate.User) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.current = u
	g.StandardLogins++
}

// Logout clears the currently authenticated user (simulating a standard logout).
func (g *Guard) Logout() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.current = nil
	g.StandardLogout++
}

// RemoveUser removes id from the guard's user store (simulating account deletion).
func (g *Guard) RemoveUser(id string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.users, id)
}

// FindUserByID looks up id in the guard's user store.
func (g *Guard) FindUserByID(_ context.Context, id string) (impersonate.User, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	u, ok := g.users[id]
	if !ok {
		return nil, impersonate.ErrUserNotFound
	}
	return u, nil
}

// QuietLogin switches the active user without incrementing StandardLogins.
func (g *Guard) QuietLogin(_ context.Context, user impersonate.User) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.LoginErr != nil {
		return g.LoginErr
	}
	g.current = user
	g.QuietLogins++
	return nil
}

// QuietLogout clears the active user without incrementing StandardLogout.
func (g *Guard) QuietLogout(_ context.Context) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.LogoutErr != nil {
		return g.LogoutErr
	}
	g.current = nil
	g.QuietLogouts++
	return nil
}

// GuardRegistry is an ordered in-memory [impersonate.GuardRegistry].
type GuardRegistry struct {
	order   []string
	guards  map[string]impersonate.Guard
	invalid map[string]bool
	nilSet  map[string]bool
}

// NewGuardRegistry constructs a registry from guards in priority order.
func NewGuardRegistry(guards ...*Guard) *GuardRegistry {
	r := &GuardRegistry{
		guards:  map[string]impersonate.Guard{},
		invalid: map[string]bool{},
		nilSet:  map[string]bool{},
	}
	for _, g := range guards {
		if g == nil {
			continue
		}
		r.order = append(r.order, g.Name())
		r.guards[g.Name()] = g
	}
	return r
}

// MarkInvalidProvider registers a guard name whose provider fails with
// [impersonate.ErrInvalidUserProvider].
func (r *GuardRegistry) MarkInvalidProvider(name string) {
	r.invalid[name] = true
}

// MarkNilGuard registers a guard name for which Guard(name) returns (nil, nil),
// exercising the manager's nil-guard defensive path.
func (r *GuardRegistry) MarkNilGuard(name string) {
	r.nilSet[name] = true
}

// GuardNames returns registered guard names in priority order.
func (r *GuardRegistry) GuardNames() []string {
	out := make([]string, len(r.order))
	copy(out, r.order)
	return out
}

// Guard returns the named guard or a typed [impersonate.GuardError].
func (r *GuardRegistry) Guard(name string) (impersonate.Guard, error) {
	if r.invalid[name] {
		return nil, &impersonate.GuardError{Kind: impersonate.ErrInvalidUserProvider, Guard: name}
	}
	if r.nilSet[name] {
		return nil, nil
	}
	g, ok := r.guards[name]
	if !ok {
		return nil, &impersonate.GuardError{Kind: impersonate.ErrMissingUserProvider, Guard: name}
	}
	return g, nil
}

// EventRecorder records dispatched [impersonate.TakeEvent] and
// [impersonate.LeaveEvent] notifications.
type EventRecorder struct {
	mu       sync.Mutex
	Takes    []impersonate.TakeEvent
	Leaves   []impersonate.LeaveEvent
	TakeErr  error
	LeaveErr error
}

// DispatchTake records event and returns TakeErr when set.
func (r *EventRecorder) DispatchTake(_ context.Context, event impersonate.TakeEvent) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Takes = append(r.Takes, event)
	return r.TakeErr
}

// DispatchLeave records event and returns LeaveErr when set.
func (r *EventRecorder) DispatchLeave(_ context.Context, event impersonate.LeaveEvent) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Leaves = append(r.Leaves, event)
	return r.LeaveErr
}
