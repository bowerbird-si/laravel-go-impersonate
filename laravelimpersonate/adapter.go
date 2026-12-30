package laravelimpersonate

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"go.laravel.com/auth"
	"go.laravel.com/cookie"
	"go.laravel.com/crypt"
	"go.laravel.com/event"
	"go.laravel.com/session"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-impersonate"
)

// authFingerprintKey matches go.laravel.com/auth's internal session key for the
// signed password fingerprint so QuietLogout clears both user ID and
// fingerprint cleanly without rotating remember tokens or invalidating the session.
const authFingerprintKey = "_auth.web.fingerprint"

// rememberSealPrefix domain-separates sealed remember-cookie payloads stored in
// session storage so ciphertexts from other features cannot be substituted.
const rememberSealPrefix = "impersonate.remember.v1|"

type requestStateKey struct{}
type internalLoginKey struct{}

type requestState struct {
	grant   string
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

// Logout flushes the session before dispatch. Retain the grant for stores
// that support deletion by token only.
func (s *requestState) captureGrant() {
	if s == nil || !s.req.HasSession() {
		return
	}
	grant, _ := s.req.Session().Value[string]("_impersonate_grant")
	s.mu.Lock()
	s.grant = grant
	s.mu.Unlock()
}

func (s *requestState) addCookie(c *http.Cookie) {
	if s == nil || c == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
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

// WithCookieSync attaches a response-cookie queue to r for custom routes that
// run outside the Laravel web middleware group and flush cookies with
// [ApplyCookies]. Routes under the web middleware group receive this queue
// automatically from Package.Register.
func WithCookieSync(r *web.Request) *web.Request {
	if r == nil {
		return nil
	}
	if requestStateFrom(r.Context()) != nil {
		return r
	}
	state := &requestState{req: r}
	req := r.WithContext(withRequestState(r.Context(), state))
	state.req = req
	return req
}

// laravelSession adapts go.laravel.com/session.Session to impersonate.Session,
// impersonate.SessionExister, impersonate.SessionIDProvider, and
// impersonate.SessionInvalidator.
type laravelSession struct {
	s *session.Session
}

func (l laravelSession) ID() string {
	return l.s.ID()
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

func (l laravelSession) Exists(key string) bool {
	return l.s.Exists(key)
}

func (l laravelSession) Regenerate() error {
	l.s.Regenerate()
	return nil
}

func (l laravelSession) Invalidate() error {
	l.s.Invalidate()
	return nil
}

// laravelCookieSealer encrypts saved remember-me cookie values at rest using
// the Laravel application's APP_KEY encrypter so server-side session stores
// with SESSION_ENCRYPT=false never persist plaintext remember credentials.
// If encryption is unavailable, Seal and Open fail closed instead of falling
// back to plaintext storage.
type laravelCookieSealer struct {
	encrypter *crypt.Encrypter
	initErr   error
}

func newLaravelCookieSealer(r *web.Request) laravelCookieSealer {
	enc, err := crypt.From(r)
	if err != nil || enc == nil {
		if err == nil {
			err = errors.New("application encrypter is unavailable")
		}
		return laravelCookieSealer{initErr: err}
	}
	return laravelCookieSealer{encrypter: enc}
}

func (s laravelCookieSealer) Seal(plaintext string) (string, error) {
	if s.initErr != nil || s.encrypter == nil {
		return "", fmt.Errorf("%w: %v", impersonate.ErrRememberSealRequired, s.initErr)
	}
	return s.encrypter.EncryptString(rememberSealPrefix + plaintext), nil
}

func (s laravelCookieSealer) Open(ciphertext string) (string, bool) {
	if s.initErr != nil || s.encrypter == nil || ciphertext == "" {
		return "", false
	}
	plain, err := s.encrypter.DecryptString(ciphertext)
	if err != nil {
		return "", false
	}
	return strings.CutPrefix(plain, rememberSealPrefix)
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

func (j *laravelCookieJar) HasCookieQueue() bool {
	return j.state != nil
}

// webGuard adapts go.laravel.com/auth's session guard for user type U.
type webGuard[U auth.Authenticatable] struct {
	req          *web.Request
	origHTTPReq  *http.Request
	users        auth.Users[U]
	mu           sync.Mutex
	loggedOut    bool
	overrideUser *U
}

func (g *webGuard[U]) Name() string {
	return impersonate.DefaultImpersonatorGuard
}

func (g *webGuard[U]) Check(_ context.Context) bool {
	g.mu.Lock()
	if g.loggedOut {
		g.mu.Unlock()
		return false
	}
	if g.overrideUser != nil {
		g.mu.Unlock()
		return true
	}
	reqCtx := g.req.Context()
	g.mu.Unlock()

	return auth.ID(reqCtx) != ""
}

func (g *webGuard[U]) User(_ context.Context) impersonate.User {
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
	reqCtx := g.req.Context()
	g.mu.Unlock()

	if auth.ID(reqCtx) == "" {
		return nil
	}
	u := auth.User[U](reqCtx)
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
	// Restore the original session-backed HTTP request context before calling
	// auth.Login if QuietLogout previously cleared the in-request auth guard.
	g.mu.Lock()
	if g.origHTTPReq != nil {
		g.req.Request = g.origHTTPReq
	}
	g.mu.Unlock()

	// auth.Login updates session.UserIDKey and the signed _auth.web.fingerprint,
	// regenerates the session, and updates the in-request auth guard without
	// rotating remember_token.
	req := g.req.WithContext(context.WithValue(g.req.Context(), internalLoginKey{}, true))
	if err := auth.Login(req, ptr, false); err != nil {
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

	// Clear Laravel's in-request auth guard identity immediately so downstream
	// handlers and event listeners in the same request (for example after a
	// cross-guard switch from "web" to "admin") see a guest on "web" instead of
	// the previous administrator.
	g.mu.Lock()
	if g.origHTTPReq == nil {
		g.origHTTPReq = g.req.Request
	}
	g.req.Request = g.origHTTPReq.WithContext(auth.WithUser[U](g.origHTTPReq.Context(), (*U)(nil)))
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

// laravelEventDispatcher forwards core TakeEvent/LeaveEvent to go.laravel.com/event
// using the request's latest context so listeners observe the post-switch auth user.
type laravelEventDispatcher struct {
	req *web.Request
}

func (d laravelEventDispatcher) DispatchTake(ctx context.Context, ev impersonate.TakeEvent) error {
	if d.req != nil {
		ctx = d.req.Context()
	}
	requestStateFrom(ctx).captureGrant()
	return event.Dispatch(ctx, TakeImpersonation{
		Impersonator:      ev.Impersonator,
		Impersonated:      ev.Impersonated,
		ImpersonatorGuard: ev.ImpersonatorGuard,
		ImpersonatedGuard: ev.ImpersonatedGuard,
	})
}

func (d laravelEventDispatcher) DispatchLeave(ctx context.Context, ev impersonate.LeaveEvent) error {
	if d.req != nil {
		ctx = d.req.Context()
	}
	return event.Dispatch(ctx, LeaveImpersonation{
		Impersonator:      ev.Impersonator,
		Impersonated:      ev.Impersonated,
		ImpersonatorGuard: ev.ImpersonatorGuard,
		ImpersonatedGuard: ev.ImpersonatedGuard,
	})
}

// ApplyCookies attaches any remember-me cookie updates queued by Take or Leave
// during r onto res. When [Package] is registered, its web middleware flushes
// cookies automatically. For routes outside the web middleware group, wrap r
// with [WithCookieSync] before calling Take/Leave and pass the response to
// ApplyCookies.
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
