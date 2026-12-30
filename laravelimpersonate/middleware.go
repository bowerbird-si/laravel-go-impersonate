package laravelimpersonate

import (
	"net/http"
	"strings"
	"sync"

	"go.laravel.com/config"
	"go.laravel.com/session"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-impersonate"
)

// ProtectFromImpersonation blocks access to sensitive routes while the visitor
// is impersonating another user (for example billing, password changes, or
// two-factor settings).
//
// If no session is attached to the request, ProtectFromImpersonation fails
// closed with HTTP 403 Forbidden. When any impersonation state (including
// partial, null-valued, or quarantined state) exists in the session:
//   - JSON requests or middleware configured with Abort: true receive HTTP 403
//     Forbidden with Cache-Control: no-store.
//   - Browser requests redirect safely back to a validated same-origin URL
//     (matching PHP's Redirect::back()) with Cache-Control: no-store.
//
// PHP equivalent: Lab404\Impersonate\Middleware\ProtectFromImpersonation
// (alias "impersonate.protect").
type ProtectFromImpersonation struct {
	// Abort forces HTTP 403 Forbidden even for browser requests instead of
	// redirecting back.
	Abort bool
}

// Handle rejects requests made during an active or quarantined impersonation session.
func (m ProtectFromImpersonation) Handle(r *web.Request, next web.Next) *web.Response {
	if r == nil || !r.HasSession() {
		return web.Fail(&web.Error{
			Status:  http.StatusForbidden,
			Message: "Impersonation protection requires an active session.",
		}).WithHeader("Cache-Control", "no-store")
	}

	if HasAnyImpersonationState(r) {
		if m.Abort || r.ExpectsJSON() {
			return web.Fail(&web.Error{
				Status:  http.StatusForbidden,
				Message: "This action is not allowed while impersonating.",
			}).WithHeader("Cache-Control", "no-store")
		}
		back := impersonate.SanitizeBackURL(
			r.Header.Get("Referer"),
			r.Session().PreviousURL(),
			r.Host,
		)
		return web.Redirect(back).WithHeader("Cache-Control", "no-store")
	}

	return next(r)
}

// sessionLockPool serializes concurrent web requests that carry the same
// incoming session cookie so session loading, auth transitions (such as
// auth.Login, auth.Logout, Take, and Leave), and session saving cannot
// interleave on stale session snapshots.
type sessionLockPool struct {
	mu      sync.Mutex
	entries map[string]*sessionLockEntry
}

type sessionLockEntry struct {
	mu   sync.Mutex
	refs int
}

func newSessionLockPool() *sessionLockPool {
	return &sessionLockPool{entries: map[string]*sessionLockEntry{}}
}

func (p *sessionLockPool) acquire(key string) func() {
	if p == nil || key == "" {
		return func() {}
	}
	p.mu.Lock()
	e, ok := p.entries[key]
	if !ok {
		e = &sessionLockEntry{}
		p.entries[key] = e
	}
	e.refs++
	p.mu.Unlock()

	e.mu.Lock()
	return func() {
		e.mu.Unlock()
		p.mu.Lock()
		e.refs--
		if e.refs == 0 {
			delete(p.entries, key)
		}
		p.mu.Unlock()
	}
}

// sessionLockMiddleware runs at the front of the web middleware stack (before
// StartSession) so concurrent requests carrying the same session cookie execute
// serially around session load, auth mutations, and session save.
type sessionLockMiddleware struct {
	locks *sessionLockPool
}

func (m sessionLockMiddleware) Handle(r *web.Request, next web.Next) *web.Response {
	if r == nil || m.locks == nil {
		return next(r)
	}
	cookieName := "laravel_session"
	if cfg := config.From(r); cfg != nil && cfg.Session.Cookie != "" {
		cookieName = cfg.Session.Cookie
	}
	if c, err := r.Cookie(cookieName); err == nil && c != nil && c.Value != "" {
		unlock := m.locks.acquire(c.Value)
		defer unlock()
	}
	return next(r)
}

// noStoreImpersonateMiddleware ensures every response under /impersonate/
// carries Cache-Control: no-store, including framework-generated 405/404
// responses that terminate before web-group middleware runs.
type noStoreImpersonateMiddleware struct{}

func (noStoreImpersonateMiddleware) Handle(r *web.Request, next web.Next) *web.Response {
	res := next(r)
	if res != nil && r != nil && r.URL != nil && strings.HasPrefix(r.URL.Path, "/impersonate/") {
		res.WithHeader("Cache-Control", "no-store")
	}
	return res
}

// A manual rotation keeps session values. Never carry the impersonation into
// that new session, even when the target user has not changed.
func staleSession(r *web.Request) bool {
	s := r.Session()
	bound, ok := s.Value[string]("_impersonate_session_id")
	if !ok {
		return s.Exists("_impersonate_grant")
	}
	if bound != s.ID() {
		return true
	}
	guard, _ := s.Value[string](StateFrom(r).coreConfig.SessionGuardUsing)
	if guard != "web" {
		return false
	}
	target, _ := s.Value[string]("_impersonate_target_id")
	current, _ := s.Value[string](session.UserIDKey)
	return target == "" || current != target
}

func discardStale(r *web.Request) {
	if !r.HasSession() || !staleSession(r) {
		return
	}
	s := r.Session()
	target, _ := s.Value[string]("_impersonate_target_id")
	current, _ := s.Value[string](session.UserIDKey)
	Clear(r)
	if current != "" && current == target {
		s.Invalidate()
	}
}

// cookieSyncMiddleware attaches a per-request state slot to ctx so view
// helpers can inspect request impersonation state, remember-me cookie updates
// from Take/Leave are attached to the HTTP response automatically, and
// independent login/logout transitions that rotate or invalidate a session ID
// revoke any impersonation grant bound to the prior session ID.
type cookieSyncMiddleware struct{}

func (cookieSyncMiddleware) Handle(r *web.Request, next web.Next) *web.Response {
	preSessionID := ""
	if r != nil && r.HasSession() {
		preSessionID = r.Session().ID()
	}
	state := &requestState{req: r}
	req := r.WithContext(withRequestState(r.Context(), state))
	state.req = req
	discardStale(req)
	state.captureGrant()
	res := next(req)
	discardStale(req)
	if preSessionID != "" && r != nil && r.HasSession() && r.Session().ID() != preSessionID && !HasAnyImpersonationState(req) {
		if st := StateFrom(req); st != nil && st.grants != nil {
			if revoker, ok := st.grants.(impersonate.SessionRevoker); ok {
				_ = revoker.RevokeSession(req.Context(), preSessionID)
			}
		}
	}
	if res != nil {
		for _, c := range state.drainCookies() {
			res.WithCookie(c)
		}
		if r != nil && r.URL != nil && strings.HasPrefix(r.URL.Path, "/impersonate/") {
			res.WithHeader("Cache-Control", "no-store")
		}
	}
	return res
}
