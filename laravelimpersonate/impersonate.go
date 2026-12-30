package laravelimpersonate

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"slices"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-impersonate"
)

// Package installs impersonation into a Laravel for Go application for user
// type U. Register it in laravel.Options.Packages:
//
//	laravel.Options{
//		Packages: []laravel.Package{
//			laravelimpersonate.New[models.User](),
//		},
//	}
//
// Impersonation requires a revocable server-side session driver (such as
// database, redis, file, or memory); Package.Register rejects
// SESSION_DRIVER=cookie at startup because stateless cookie sessions cannot
// revoke superseded impersonation cookies after Take or Leave.
//
// PHP equivalent: Lab404\Impersonate\ImpersonateServiceProvider.
type Package[U auth.Authenticatable] struct {
	configure []func(cfg *Config[U])
}

// New returns a [*Package] for user type U. Optional callbacks run in order
// after IMPERSONATE_* environment variables are loaded.
func New[U auth.Authenticatable](configure ...func(cfg *Config[U])) *Package[U] {
	return &Package[U]{configure: slices.Clone(configure)}
}

// Register validates configuration, rejects stateless cookie sessions, installs
// immutable per-application services and the single-use grant store, appends
// cookie synchronization middleware to the web stack, registers template
// helpers (impersonating, canImpersonate, canBeImpersonated), and optionally
// mounts the CSRF-protected POST take/leave routes.
func (p *Package[U]) Register(app *laravel.Registrar) error {
	if p == nil {
		return errors.New("laravelimpersonate: package is nil; construct it with New")
	}

	if app.Config() != nil && app.Config().Session.Driver == "cookie" {
		return fmt.Errorf("laravelimpersonate: %w: SESSION_DRIVER=cookie cannot revoke superseded sessions after Take or Leave; configure a server-side session driver (database, redis, file, or memory)", impersonate.ErrInvalidConfig)
	}

	env := app.Env()
	cfg := ConfigFromEnv[U](env)
	if err := env.Err(); err != nil {
		return fmt.Errorf("laravelimpersonate: %w", err)
	}
	for _, fn := range p.configure {
		if fn != nil {
			fn(&cfg)
		}
	}
	cfg = cfg.clone()
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("laravelimpersonate: %w", err)
	}

	grants := cfg.GrantStore
	if grants == nil {
		grants = impersonate.NewMemoryGrantStore()
	}

	coreCfg := cfg.ToCoreConfig()
	locks := newSessionLockPool()
	svc := &Service[U]{
		config:     cfg,
		coreConfig: coreCfg,
		grants:     grants,
	}
	state := &State{
		coreConfig: coreCfg,
		grants:     grants,
		locks:      locks,
	}

	app.Services(svc)
	app.Services(state)
	app.Listeners(
		laravel.Listen(func(ctx context.Context, _ auth.LoggedIn[U]) error {
			if ctx.Value(internalLoginKey{}) != true {
				clearAfterAuth(ctx)
			}
			return nil
		}),
		laravel.Listen(func(ctx context.Context, _ auth.LoggedOut[U]) error { clearAfterAuth(ctx); return nil }),
		laravel.Listen(func(ctx context.Context, _ auth.CurrentDeviceLoggedOut[U]) error { clearAfterAuth(ctx); return nil }),
	)

	// Attach global Cache-Control: no-store enforcement for impersonation routes
	// (covering router-level 405/404 responses), per-session-cookie serialization
	// before StartSession so concurrent Logout/Login and Leave requests cannot
	// interleave on stale session snapshots, and per-request cookie sync +
	// session-revocation tracking on the web stack.
	app.Middleware(func(m *laravel.Middleware) {
		m.Global.Append(noStoreImpersonateMiddleware{})
		m.Web.Prepend(sessionLockMiddleware{locks: locks})
		m.Web.Append(cookieSyncMiddleware{})
	})

	// Register template functions mirroring PHP's @impersonating,
	// @canImpersonate, and @canBeImpersonated Blade directives.
	app.ViewFuncs(func(ctx context.Context) template.FuncMap {
		return template.FuncMap{
			"impersonating": func(guard ...string) bool {
				rs := requestStateFrom(ctx)
				if rs == nil || rs.req == nil {
					return false
				}
				req := rs.req.WithContext(ctx)
				mgr, err := Manager[U](req)
				if err != nil {
					return false
				}
				g := ""
				if len(guard) > 0 {
					g = guard[0]
				}
				return mgr.IsImpersonatingOnGuard(ctx, g)
			},
			"canImpersonate": func(guard ...string) bool {
				rs := requestStateFrom(ctx)
				if rs == nil || rs.req == nil {
					return false
				}
				req := rs.req.WithContext(ctx)
				mgr, err := Manager[U](req)
				if err != nil {
					return false
				}
				g := ""
				if len(guard) > 0 {
					g = guard[0]
				}
				return mgr.CanImpersonate(ctx, g)
			},
			"canBeImpersonated": func(target any, guard ...string) bool {
				rs := requestStateFrom(ctx)
				if rs == nil || rs.req == nil || target == nil {
					return false
				}
				u, ok := target.(impersonate.User)
				if !ok {
					return false
				}
				req := rs.req.WithContext(ctx)
				mgr, err := Manager[U](req)
				if err != nil {
					return false
				}
				g := ""
				if len(guard) > 0 {
					g = guard[0]
				}
				return mgr.CanBeImpersonated(ctx, u, g)
			},
		}
	})

	if cfg.RegisterRoutes {
		app.Web(func(route *routing.Router, _ *config.Config) {
			Routes[U](route)
		})
	}

	return nil
}

// Service holds immutable per-application impersonation configuration for U.
type Service[U auth.Authenticatable] struct {
	config     Config[U]
	coreConfig impersonate.Config
	grants     impersonate.GrantStore
}

// Config returns an isolated copy of the validated adapter configuration.
func (s *Service[U]) Config() Config[U] {
	return s.config.clone()
}

// CoreConfig returns an isolated copy of the validated core configuration.
func (s *Service[U]) CoreConfig() impersonate.Config {
	return s.coreConfig.Clone()
}

// State holds non-generic impersonation configuration so middleware and session
// helpers work without a user type parameter.
type State struct {
	coreConfig impersonate.Config
	grants     impersonate.GrantStore
	locks      *sessionLockPool
}

// CoreConfig returns an isolated copy of the core configuration.
func (s *State) CoreConfig() impersonate.Config {
	return s.coreConfig.Clone()
}

// From resolves the application's [*Service] for user type U from ctx.
func From[U auth.Authenticatable](ctx context.Context) *Service[U] {
	return laravel.ServicesOf[*Service[U]](ctx)
}

// StateFrom resolves the non-generic [*State] from ctx.
func StateFrom(ctx context.Context) *State {
	return laravel.ServicesOf[*State](ctx)
}

// Manager constructs a request-scoped [*impersonate.Manager] bound to r's
// session, authentication guards, sealed remember-cookie jar, single-use grant
// store, and Laravel event dispatcher.
func Manager[U auth.Authenticatable](r *web.Request) (*impersonate.Manager, error) {
	mgr, _, err := managerWithRegistry[U](r)
	return mgr, err
}

func managerWithRegistry[U auth.Authenticatable](r *web.Request) (*impersonate.Manager, *laravelGuardRegistry[U], error) {
	if r == nil || !r.HasSession() {
		return nil, nil, impersonate.ErrNoSession
	}
	svc := From[U](r)
	rs := requestStateFrom(r.Context())

	sess := laravelSession{s: r.Session()}
	guards := newGuardRegistry[U](r, svc)

	opts := []impersonate.Option{
		impersonate.WithPolicy(svc.config.Policy),
		impersonate.WithCookieJar(&laravelCookieJar{req: r, state: rs}),
		impersonate.WithCookieSealer(newLaravelCookieSealer(r)),
		impersonate.WithGrantStore(svc.grants),
		impersonate.WithEventDispatcher(laravelEventDispatcher{req: r}),
	}

	mgr, err := impersonate.NewManager(svc.coreConfig.Clone(), sess, guards, opts...)
	if err != nil {
		return nil, nil, err
	}
	return mgr, guards, nil
}

// Take starts impersonating target on the optional guard (defaulting to
// Config.DefaultImpersonatorGuard) on behalf of the currently authenticated user.
func Take[U auth.Authenticatable](r *web.Request, target *U, guardName ...string) error {
	if target == nil {
		return impersonate.ErrUserNotFound
	}
	g := ""
	if len(guardName) > 0 {
		g = guardName[0]
	}
	return TakeUser[U](r, *target, g)
}

// TakeUser starts impersonating any [impersonate.User] (supporting cross-guard
// user models of another type) on guardName.
func TakeUser[U auth.Authenticatable](r *web.Request, target impersonate.User, guardName string) error {
	mgr, reg, err := managerWithRegistry[U](r)
	if err != nil {
		return err
	}
	curGuardName := mgr.CurrentAuthGuardName(r.Context())
	if curGuardName == "" {
		return impersonate.ErrUnauthenticated
	}
	curGuard, err := reg.Guard(curGuardName)
	if err != nil {
		return err
	}
	actor := curGuard.User(r.Context())
	if actor == nil {
		return impersonate.ErrUnauthenticated
	}
	return mgr.Take(r.Context(), actor, target, guardName)
}

// TakeByID resolves targetID on guardName (defaulting to DefaultImpersonatorGuard)
// and begins impersonating them for the currently authenticated user.
func TakeByID[U auth.Authenticatable](r *web.Request, targetID string, guardName ...string) error {
	mgr, reg, err := managerWithRegistry[U](r)
	if err != nil {
		return err
	}
	curGuardName := mgr.CurrentAuthGuardName(r.Context())
	if curGuardName == "" {
		return impersonate.ErrUnauthenticated
	}
	curGuard, err := reg.Guard(curGuardName)
	if err != nil {
		return err
	}
	actor := curGuard.User(r.Context())
	if actor == nil {
		return impersonate.ErrUnauthenticated
	}
	g := ""
	if len(guardName) > 0 {
		g = guardName[0]
	}
	return mgr.TakeByID(r.Context(), actor, targetID, g)
}

// Leave ends the active impersonation and restores the original impersonator
// recorded in server-side session state.
func Leave[U auth.Authenticatable](r *web.Request) error {
	mgr, err := Manager[U](r)
	if err != nil {
		return err
	}
	return mgr.Leave(r.Context())
}

// IsImpersonating reports whether r's session currently holds an active
// impersonation. Returns false when no session is attached.
func IsImpersonating(r *web.Request) bool {
	if r == nil || !r.HasSession() {
		return false
	}
	id, ok := ImpersonatorID(r)
	return ok && id != ""
}

// HasAnyImpersonationState reports whether any impersonation session key
// exists in r's session (including present-but-nil markers, credential/target
// bindings, saved remember cookies, grant tokens, or quarantine markers).
func HasAnyImpersonationState(r *web.Request) bool {
	if r == nil || !r.HasSession() {
		return false
	}
	s := r.Session()
	for _, key := range StateFrom(r).coreConfig.AllSessionKeys() {
		if s.Exists(key) {
			return true
		}
	}
	return false
}

// ImpersonatorID returns the original impersonator's identifier stored in r's session.
func ImpersonatorID(r *web.Request) (string, bool) {
	if r == nil || !r.HasSession() {
		return "", false
	}
	if staleSession(r) {
		return "", false
	}
	return r.Session().Value[string](StateFrom(r).coreConfig.SessionKey)
}

// ImpersonatorGuardName returns the original impersonator's guard stored in r's session.
func ImpersonatorGuardName(r *web.Request) (string, bool) {
	if r == nil || !r.HasSession() {
		return "", false
	}
	return r.Session().Value[string](StateFrom(r).coreConfig.SessionGuard)
}

// ImpersonatorGuardUsingName returns the target guard stored in r's session.
func ImpersonatorGuardUsingName(r *web.Request) (string, bool) {
	if r == nil || !r.HasSession() {
		return "", false
	}
	return r.Session().Value[string](StateFrom(r).coreConfig.SessionGuardUsing)
}

// Impersonator resolves the original impersonator user from their guard provider,
// or returns (nil, nil) if not impersonating.
func Impersonator[U auth.Authenticatable](r *web.Request) (impersonate.User, error) {
	mgr, err := Manager[U](r)
	if err != nil {
		return nil, err
	}
	return mgr.Impersonator(r.Context())
}

// CanImpersonate reports whether the user authenticated on guardName (or the
// current authenticated guard when omitted) is authorized to impersonate.
func CanImpersonate[U auth.Authenticatable](r *web.Request, guardName ...string) bool {
	mgr, err := Manager[U](r)
	if err != nil {
		return false
	}
	g := ""
	if len(guardName) > 0 {
		g = guardName[0]
	}
	return mgr.CanImpersonate(r.Context(), g)
}

// CanBeImpersonated reports whether target can be impersonated by the user
// currently authenticated on guardName (or the current guard when omitted).
func CanBeImpersonated[U auth.Authenticatable](r *web.Request, target impersonate.User, guardName ...string) bool {
	mgr, err := Manager[U](r)
	if err != nil {
		return false
	}
	g := ""
	if len(guardName) > 0 {
		g = guardName[0]
	}
	return mgr.CanBeImpersonated(r.Context(), target, g)
}

func clearAfterAuth(ctx context.Context) {
	if state := requestStateFrom(ctx); state != nil {
		state.mu.Lock()
		grant := state.grant
		state.grant = ""
		state.mu.Unlock()
		if grant != "" && state.req.HasSession() && !state.req.Session().Exists("_impersonate_grant") {
			_ = StateFrom(state.req).grants.Delete(ctx, grant)
		}
		Clear(state.req)
	}
}

// Clear removes all impersonation state from r's session, revokes any active
// server-side grant, and forgets saved remember cookies and leave-redirect
// overrides. Call Clear on custom login flows if you want to discard stale
// impersonation metadata.
func Clear(r *web.Request) {
	if r == nil || !r.HasSession() {
		return
	}
	st := StateFrom(r)
	s := r.Session()
	if st.grants != nil {
		if tok, ok := s.Value[string]("_impersonate_grant"); ok && tok != "" {
			_ = st.grants.Delete(r.Context(), tok)
		}
	}
	keys := append(st.coreConfig.AllSessionKeys(), impersonate.LeaveRedirectToSessionKey)
	s.Forget(keys...)
}

// SetLeaveRedirectTo stores a validated one-shot redirect override in the
// session for the next Leave call (mirroring PHP's
// session()->put('laravel-impersonate:leave_redirect_to', ...)).
func SetLeaveRedirectTo(r *web.Request, target string) error {
	if r == nil || !r.HasSession() {
		return errMissingSession
	}
	if err := impersonate.ValidateRedirectTarget(target); err != nil {
		return err
	}
	r.Session().Put(impersonate.LeaveRedirectToSessionKey, target)
	return nil
}
