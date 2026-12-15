package laravelimpersonate

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"

	"go.laravel.com/auth"
	"go.laravel.com/cookie"
	"go.laravel.com/event"
	"go.laravel.com/session"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-impersonate"
)

// authFingerprintKey matches go.laravel.com/auth's internal session key for the
// signed password fingerprint so QuietLogout clears both user ID and
// fingerprint cleanly without rotating remember tokens or invalidating the session.
const authFingerprintKey = "_auth.web.fingerprint"

type requestStateKey struct{}

type requestState struct {
	req     *web.Request
	mu      sync.Mutex
	cookies []*http.Cookie
}

func withRequestState(ctx context.Context, state *requestState) context.Context {
	return context.WithValue(ctx, requestStateKey{}, state)
}

func requestStateFrom(ctx context.Context) *requestState {
	s, _ := ctx.Value(requestStateKey{}).(*requestState)
	return s
}

func (s *requestState) addCookie(c *http.Cookie) {
	if s == nil || c == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Replace any earlier cookie with the same name.
	for i, existing := range s.cookies {
		if existing.Name == c.Name {
			s.cookies[i] = c
			return
		}
	}
	s.cookies = append(s.cookies, c)
}

func (s *requestState) drainCookies() []*http.Cookie {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.cookies
	s.cookies = nil
	return out
}

// laravelSession adapts go.laravel.com/session.Session to impersonate.Session.
type laravelSession struct {
	s *session.Session
}

func (l laravelSession) Get(key string) (any, bool) {
	if !l.s.Exists(key) {
		return nil, false
	}
	return l.s.Get(key), true
}

func (l laravelSession) Put(key string, value any) {
	l.s.Put(key, value)
}

func (l laravelSession) Forget(keys ...string) {
	l.s.Forget(keys...)
}

func (l laravelSession) Has(key string) bool {
	return l.s.Has(key)
}

func (l laravelSession) Regenerate() error {
	l.s.Regenerate()
	return nil
}

// laravelCookieJar adapts web.Request incoming cookies and outgoing response
// cookies (flushed via cookieSyncMiddleware or ApplyCookies).
type laravelCookieJar struct {
	req   *web.Request
	state *requestState
}

func (j *laravelCookieJar) RequestCookies() map[string]string {
	incoming := j.req.Cookies()
	out := make(map[string]string, len(incoming))
	for _, c := range incoming {
		if c != nil && c.Name != "" {
			out[c.Name] = c.Value
		}
	}
	return out
}

func (j *laravelCookieJar) QueueCookie(name, value string) {
	j.state.addCookie(cookie.Forever(name, value))
}

func (j *laravelCookieJar) ForgetCookie(name string) {
	j.state.addCookie(cookie.Forget(name))
}

// webGuard adapts go.laravel.com/auth's session guard for user type U.
type webGuard[U auth.Authenticatable] struct {
	req          *web.Request
	users        auth.Users[U]
	mu           sync.Mutex
	loggedOut    bool
	overrideUser *U
}

func (g *webGuard[U]) Name() string {
	return impersonate.DefaultImpersonatorGuard
}

func (g *webGuard[U]) Check(ctx context.Context) bool {
	g.mu.Lock()
	if g.loggedOut {
		g.mu.Unlock()
		return false
	}
	if g.overrideUser != nil {
		g.mu.Unlock()
		return true
	}
	g.mu.Unlock()

	return auth.ID(ctx) != ""
}

func (g *webGuard[U]) User(ctx context.Context) impersonate.User {
	g.mu.Lock()
	if g.loggedOut {
		g.mu.Unlock()
		return nil
	}
	if g.overrideUser != nil {
		copied := *g.overrideUser
		g.mu.Unlock()
		return copied
	}
	g.mu.Unlock()

	if auth.ID(ctx) == "" {
		return nil
	}
	u := auth.User[U](ctx)
	if u == nil {
		return nil
	}
	return *u
}

func (g *webGuard[U]) FindUserByID(ctx context.Context, id string) (impersonate.User, error) {
	u, err := g.users.Find(ctx, id)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return nil, impersonate.ErrUserNotFound
	}
	return *u, nil
}

func (g *webGuard[U]) QuietLogin(_ context.Context, user impersonate.User) error {
	ptr, ok := extractUserPtr[U](user)
	if !ok || ptr == nil {
		return fmt.Errorf("laravelimpersonate: incompatible user type %T for web guard", user)
	}
	// auth.Login updates session.UserIDKey and the signed _auth.web.fingerprint,
	// regenerates the session, and updates the in-request auth guard without
	// rotating remember_token.
	if err := auth.Login(g.req, ptr, false); err != nil {
		return err
	}
	copied := *ptr
	g.mu.Lock()
	g.loggedOut = false
	g.overrideUser = &copied
	g.mu.Unlock()
	return nil
}

func (g *webGuard[U]) QuietLogout(_ context.Context) error {
	if !g.req.HasSession() {
		return impersonate.ErrNoSession
	}
	// Clear auth session keys without rotating remember_token or invalidating
	// the session (which would drop impersonation state).
	g.req.Session().Forget(session.UserIDKey, authFingerprintKey)
	g.mu.Lock()
	g.loggedOut = true
	g.overrideUser = nil
	g.mu.Unlock()
	return nil
}

func extractUserPtr[U auth.Authenticatable](u impersonate.User) (*U, bool) {
	if u == nil {
		return nil, false
	}
	if ptr, ok := any(u).(*U); ok {
		return ptr, true
	}
	if val, ok := any(u).(U); ok {
		return &val, true
	}
	return nil, false
}

// laravelGuardRegistry resolves the built-in "web" guard plus any configured
// AdditionalGuards in priority order.
type laravelGuardRegistry[U auth.Authenticatable] struct {
	order   []string
	guards  map[string]impersonate.Guard
	invalid map[string]bool
}

func newGuardRegistry[U auth.Authenticatable](r *web.Request, svc *Service[U]) *laravelGuardRegistry[U] {
	users := svc.config.Users
	if users == nil {
		users = auth.ModelUsers[U]{}
	}
	wg := &webGuard[U]{req: r, users: users}

	reg := &laravelGuardRegistry[U]{
		order:   []string{impersonate.DefaultImpersonatorGuard},
		guards:  map[string]impersonate.Guard{impersonate.DefaultImpersonatorGuard: wg},
		invalid: map[string]bool{},
	}
	for _, name := range svc.config.InvalidGuards {
		reg.invalid[name] = true
	}
	for _, extra := range svc.config.AdditionalGuards {
		if extra.Build == nil || extra.Name == "" {
			continue
		}
		reg.order = append(reg.order, extra.Name)
		reg.guards[extra.Name] = extra.Build(r)
	}
	return reg
}

func (r *laravelGuardRegistry[U]) GuardNames() []string {
	out := make([]string, len(r.order))
	copy(out, r.order)
	return out
}

func (r *laravelGuardRegistry[U]) Guard(name string) (impersonate.Guard, error) {
	if r.invalid[name] {
		return nil, &impersonate.GuardError{Kind: impersonate.ErrInvalidUserProvider, Guard: name}
	}
	g, ok := r.guards[name]
	if !ok {
		return nil, &impersonate.GuardError{Kind: impersonate.ErrMissingUserProvider, Guard: name}
	}
	return g, nil
}

// laravelEventDispatcher forwards core TakeEvent/LeaveEvent to go.laravel.com/event.
type laravelEventDispatcher struct{}

func (laravelEventDispatcher) DispatchTake(ctx context.Context, ev impersonate.TakeEvent) error {
	return dispatchEvent(ctx, TakeImpersonation{
		Impersonator:      ev.Impersonator,
		Impersonated:      ev.Impersonated,
		ImpersonatorGuard: ev.ImpersonatorGuard,
		ImpersonatedGuard: ev.ImpersonatedGuard,
	})
}

func (laravelEventDispatcher) DispatchLeave(ctx context.Context, ev impersonate.LeaveEvent) error {
	return dispatchEvent(ctx, LeaveImpersonation{
		Impersonator:      ev.Impersonator,
		Impersonated:      ev.Impersonated,
		ImpersonatorGuard: ev.ImpersonatorGuard,
		ImpersonatedGuard: ev.ImpersonatedGuard,
	})
}

func dispatchEvent(ctx context.Context, ev any) error {
	// event.Dispatch panics only if ctx lacks a Laravel application scope.
	// Guard with a safe helper when called inside real Laravel requests.
	return event.Dispatch(ctx, ev)
}

// ApplyCookies attaches any remember-me cookie updates queued by Take or Leave
// during r onto res. When [Package] is registered, its web middleware flushes
// cookies automatically, so calling ApplyCookies is only needed on routes
// outside the web middleware group.
func ApplyCookies(r *web.Request, res *web.Response) *web.Response {
	if r == nil || res == nil {
		return res
	}
	state := requestStateFrom(r.Context())
	if state == nil {
		return res
	}
	for _, c := range state.drainCookies() {
		res.WithCookie(c)
	}
	return res
}

// errMissingSession is returned when an operation requires a Laravel session.
var errMissingSession = errors.New("laravelimpersonate: request has no session; run inside StartSession")
