package laravelimpersonate

import "github.com/bowerbird-si/laravel-go-impersonate"

// TakeImpersonation is dispatched through go.laravel.com/event when
// impersonation starts.
//
// PHP equivalent: Lab404\Impersonate\Events\TakeImpersonation.
type TakeImpersonation struct {
	// Impersonator is the original user who initiated impersonation.
	Impersonator impersonate.User
	// Impersonated is the target user being impersonated.
	Impersonated impersonate.User
	// ImpersonatorGuard is the guard the impersonator was signed in on.
	ImpersonatorGuard string
	// ImpersonatedGuard is the guard used for the impersonated user.
	ImpersonatedGuard string
}

// LeaveImpersonation is dispatched through go.laravel.com/event when
// impersonation ends.
//
// PHP equivalent: Lab404\Impersonate\Events\LeaveImpersonation.
type LeaveImpersonation struct {
	// Impersonator is the restored original user.
	Impersonator impersonate.User
	// Impersonated is the user who was being impersonated (may be nil if that
	// account was removed during the session).
	Impersonated impersonate.User
	// ImpersonatorGuard is the guard restored for the impersonator.
	ImpersonatorGuard string
	// ImpersonatedGuard is the guard that was used during impersonation.
	ImpersonatedGuard string
}
