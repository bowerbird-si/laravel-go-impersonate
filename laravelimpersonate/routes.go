package laravelimpersonate

import (
	"errors"
	"net/http"

	"go.laravel.com/auth"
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
//
// PHP equivalent: Lab404\Impersonate\Controllers\ImpersonateController::take().
func TakeHandler[U auth.Authenticatable]() web.Handler {
	return func(r *web.Request) *web.Response {
		if !r.HasSession() {
			return web.Fail(&web.Error{
				Status:  http.StatusForbidden,
				Message: "Session is required for impersonation.",
			}).WithHeader("Cache-Control", "no-store")
		}

		mgr, reg, err := managerWithRegistry[U](r)
		if err != nil {
			return web.Fail(err).WithHeader("Cache-Control", "no-store")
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
			return mapTakeError(err)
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
//
// PHP equivalent: Lab404\Impersonate\Controllers\ImpersonateController::leave().
func LeaveHandler[U auth.Authenticatable]() web.Handler {
	return func(r *web.Request) *web.Response {
		if !r.HasSession() {
			return web.Fail(&web.Error{
				Status:  http.StatusForbidden,
				Message: "Session is required for impersonation.",
			}).WithHeader("Cache-Control", "no-store")
		}

		mgr, err := Manager[U](r)
		if err != nil {
			return web.Fail(err).WithHeader("Cache-Control", "no-store")
		}

		if err := mgr.Leave(r.Context()); err != nil {
			return mapLeaveError(err)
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

func mapTakeError(err error) *web.Response {
	switch {
	case errors.Is(err, impersonate.ErrUnauthenticated):
		return web.Fail(auth.ErrUnauthenticated).WithHeader("Cache-Control", "no-store")
	case errors.Is(err, impersonate.ErrSelfImpersonation),
		errors.Is(err, impersonate.ErrAlreadyImpersonating),
		errors.Is(err, impersonate.ErrCannotImpersonate),
		errors.Is(err, impersonate.ErrCannotBeImpersonated):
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
