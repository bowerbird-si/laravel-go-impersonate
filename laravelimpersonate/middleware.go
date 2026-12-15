package laravelimpersonate

import (
	"net/http"
	"strings"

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

// cookieSyncMiddleware attaches a per-request state slot to ctx so view
// helpers can inspect request impersonation state and remember-me cookie updates
// from Take/Leave are attached to the HTTP response automatically.
type cookieSyncMiddleware struct{}

func (cookieSyncMiddleware) Handle(r *web.Request, next web.Next) *web.Response {
	state := &requestState{req: r}
	req := r.WithContext(withRequestState(r.Context(), state))
	state.req = req
	res := next(req)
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
