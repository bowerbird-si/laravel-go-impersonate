package laravelimpersonate

import (
	"crypto/subtle"
	"errors"
	"net/http"

	"go.laravel.com/auth"
	"go.laravel.com/cookie"
	"go.laravel.com/crypt"
	"go.laravel.com/middleware"
	"go.laravel.com/routing"
	"go.laravel.com/urls"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-impersonate"
)

// Routes registers the CSRF-protected POST impersonation routes on route,
// mirroring PHP's Route::impersonate() macro with POST-only CSRF hardening:
//
//   - POST /impersonate/take/{id}/{guardName?} (named "impersonate")
//   - POST /impersonate/leave                  (named "impersonate.leave")
//
// Mount Routes inside Routes.Web (which runs StartSession, EncryptCookies,
// ValidateCSRFToken, and auth.Session[U]{}).
func Routes[U auth.Authenticatable](route *routing.Router) {
	route.Post("/impersonate/take/{id}/{guardName?}", TakeHandler[U]()).Name("impersonate")
	route.Post("/impersonate/leave", LeaveHandler[U]()).Name("impersonate.leave")
}

// TakeHandler returns the HTTP handler for POST /impersonate/take/{id}/{guardName?}.
// In addition to Laravel's web CSRF middleware, TakeHandler explicitly enforces
// POST and validates the current session CSRF token (rejecting stale or missing
// tokens even when Sec-Fetch-Site: same-origin is sent).
//
// PHP equivalent: Lab404\Impersonate\Controllers\ImpersonateController::take().
func TakeHandler[U auth.Authenticatable]() web.Handler {
	return func(r *web.Request) *web.Response {
		if r.Method != http.MethodPost {
			return web.Fail(&web.Error{
				Status:  http.StatusMethodNotAllowed,
				Message: "Method not allowed.",
			}).WithHeader("Allow", http.MethodPost).WithHeader("Cache-Control", "no-store")
		}
		if !r.HasSession() {
			return web.Fail(&web.Error{
				Status:  http.StatusForbidden,
				Message: "Session is required for impersonation.",
			}).WithHeader("Cache-Control", "no-store")
		}
		if err := requireCurrentCSRFToken(r); err != nil {
			return web.Fail(err).WithHeader("Cache-Control", "no-store")
		}

		mgr, reg, err := managerWithRegistry[U](r)
		if err != nil {
			return mapTakeError(err)
		}

		curGuardName := mgr.CurrentAuthGuardName(r.Context())
		if curGuardName == "" {
			return web.Fail(auth.ErrUnauthenticated).WithHeader("Cache-Control", "no-store")
		}
		curGuard, err := reg.Guard(curGuardName)
		if err != nil {
			return web.Fail(auth.ErrUnauthenticated).WithHeader("Cache-Control", "no-store")
		}
		actor := curGuard.User(r.Context())
		if actor == nil {
			return web.Fail(auth.ErrUnauthenticated).WithHeader("Cache-Control", "no-store")
		}

		id := r.PathValue("id")
		guardName := r.PathValue("guardName")
		if err := mgr.TakeByID(r.Context(), actor, id, guardName); err != nil {
			var evErr *impersonate.EventDispatchError
			if errors.As(err, &evErr) && evErr.Committed {
				// Identity switch already committed; report listener error and
				// still complete the redirect and remember-cookie flush.
				r.Report(err)
			} else {
				return mapTakeError(err)
			}
		}

		loc, isBack, err := mgr.TakeRedirectTo(routeLookup(r), r.Host)
		if err != nil {
			loc = "/"
			isBack = false
		}
		if isBack {
			loc = impersonate.SanitizeBackURL(r.Header.Get("Referer"), r.Session().PreviousURL(), r.Host)
		}
		res := web.Redirect(loc).WithHeader("Cache-Control", "no-store")
		return ApplyCookies(r, res)
	}
}

// LeaveHandler returns the HTTP handler for POST /impersonate/leave.
// In addition to Laravel's web CSRF middleware, LeaveHandler explicitly
// enforces POST and validates the current session CSRF token (rejecting stale
// or missing tokens even when Sec-Fetch-Site: same-origin is sent).
//
// PHP equivalent: Lab404\Impersonate\Controllers\ImpersonateController::leave().
func LeaveHandler[U auth.Authenticatable]() web.Handler {
	return func(r *web.Request) *web.Response {
		if r.Method != http.MethodPost {
			return web.Fail(&web.Error{
				Status:  http.StatusMethodNotAllowed,
				Message: "Method not allowed.",
			}).WithHeader("Allow", http.MethodPost).WithHeader("Cache-Control", "no-store")
		}
		if !r.HasSession() {
			return web.Fail(&web.Error{
				Status:  http.StatusForbidden,
				Message: "Session is required for impersonation.",
			}).WithHeader("Cache-Control", "no-store")
		}
		if err := requireCurrentCSRFToken(r); err != nil {
			return web.Fail(err).WithHeader("Cache-Control", "no-store")
		}

		mgr, err := Manager[U](r)
		if err != nil {
			return mapLeaveError(err)
		}

		if err := mgr.Leave(r.Context()); err != nil {
			var evErr *impersonate.EventDispatchError
			if errors.As(err, &evErr) && evErr.Committed {
				r.Report(err)
			} else {
				return mapLeaveError(err)
			}
		}

		loc, isBack, err := mgr.LeaveRedirectTo(routeLookup(r), r.Host)
		if err != nil {
			loc = "/"
			isBack = false
		}
		if isBack {
			loc = impersonate.SanitizeBackURL(r.Header.Get("Referer"), r.Session().PreviousURL(), r.Host)
		}
		res := web.Redirect(loc).WithHeader("Cache-Control", "no-store")
		return ApplyCookies(r, res)
	}
}

// requireCurrentCSRFToken verifies that the request carries the active session
// CSRF token in _token, X-CSRF-TOKEN, or X-XSRF-TOKEN regardless of
// Sec-Fetch-Site, ensuring stale tokens from before a Take or Leave transition
// are always rejected.
func requireCurrentCSRFToken(r *web.Request) error {
	if err := r.ParseInput(); err != nil {
		return err
	}
	var body struct {
		Token string `json:"_token"`
	}
	sent := ""
	if err := r.BindInto(&body); err == nil && body.Token != "" {
		sent = body.Token
	}
	if sent == "" {
		sent = r.Header.Get("X-CSRF-TOKEN")
	}
	if sent == "" {
		if xsrf := r.Header.Get("X-XSRF-TOKEN"); xsrf != "" {
			if encrypter, err := crypt.From(r); err == nil && encrypter != nil {
				if decrypted, ok := cookie.Decrypt(encrypter, "XSRF-TOKEN", xsrf); ok {
					sent = decrypted
				} else {
					sent = xsrf
				}
			} else {
				sent = xsrf
			}
		}
	}
	expected := r.Session().Token()
	if sent == "" || expected == "" || subtle.ConstantTimeCompare([]byte(sent), []byte(expected)) != 1 {
		return middleware.ErrCSRFTokenMismatch
	}
	return nil
}

func mapTakeError(err error) *web.Response {
	switch {
	case errors.Is(err, impersonate.ErrUnauthenticated):
		return web.Fail(auth.ErrUnauthenticated).WithHeader("Cache-Control", "no-store")
	case errors.Is(err, impersonate.ErrSelfImpersonation),
		errors.Is(err, impersonate.ErrAlreadyImpersonating),
		errors.Is(err, impersonate.ErrCannotImpersonate),
		errors.Is(err, impersonate.ErrCannotBeImpersonated),
		errors.Is(err, impersonate.ErrMultipleGuardsAuthenticated),
		errors.Is(err, impersonate.ErrMissingCredential):
		return web.Fail(&web.Error{
			Status:  http.StatusForbidden,
			Message: "Impersonation is not allowed.",
		}).WithHeader("Cache-Control", "no-store")
	case errors.Is(err, impersonate.ErrUserNotFound):
		return web.Fail(&web.Error{
			Status:  http.StatusNotFound,
			Message: "User not found.",
		}).WithHeader("Cache-Control", "no-store")
	case errors.Is(err, impersonate.ErrInvalidUserID),
		errors.Is(err, impersonate.ErrInvalidGuard),
		errors.Is(err, impersonate.ErrMissingUserProvider),
		errors.Is(err, impersonate.ErrInvalidUserProvider):
		return web.Fail(&web.Error{
			Status:  http.StatusBadRequest,
			Message: "Invalid impersonation request.",
		}).WithHeader("Cache-Control", "no-store")
	default:
		return web.Fail(&web.Error{
			Status:  http.StatusInternalServerError,
			Message: "Impersonation failed.",
		}).WithHeader("Cache-Control", "no-store")
	}
}

func mapLeaveError(err error) *web.Response {
	switch {
	case errors.Is(err, impersonate.ErrNotImpersonating),
		errors.Is(err, impersonate.ErrCorruptState),
		errors.Is(err, impersonate.ErrCredentialChanged),
		errors.Is(err, impersonate.ErrUserNotFound),
		errors.Is(err, impersonate.ErrMissingUserProvider),
		errors.Is(err, impersonate.ErrInvalidUserProvider):
		return web.Fail(&web.Error{
			Status:  http.StatusForbidden,
			Message: "Cannot leave impersonation.",
		}).WithHeader("Cache-Control", "no-store")
	default:
		return web.Fail(&web.Error{
			Status:  http.StatusInternalServerError,
			Message: "Leaving impersonation failed.",
		}).WithHeader("Cache-Control", "no-store")
	}
}

func routeLookup(r *web.Request) func(name string) (string, bool) {
	return func(name string) (string, bool) {
		if !urls.Has(r, name) {
			return "", false
		}
		u, err := urls.Route(r, name)
		if err != nil {
			return "", false
		}
		return u, true
	}
}
