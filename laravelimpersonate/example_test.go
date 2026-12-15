package laravelimpersonate_test

import (
	"context"
	"fmt"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-impersonate/laravelimpersonate"
)

type exampleUser struct {
	ID       string
	Password string
	IsAdmin  bool
}

func (u exampleUser) AuthIdentifier() string    { return u.ID }
func (u exampleUser) AuthPassword() string      { return u.Password }
func (u exampleUser) AuthRememberToken() string { return "" }
func (u exampleUser) CanImpersonate() bool      { return u.IsAdmin }
func (u exampleUser) CanBeImpersonated() bool   { return !u.IsAdmin }

// Example shows how to install laravelimpersonate, register CSRF-protected
// POST take/leave routes, protect sensitive routes, and listen for audit events.
func Example() {
	opts := laravel.Options{
		Packages: []laravel.Package{
			laravelimpersonate.New[exampleUser](func(cfg *laravelimpersonate.Config[exampleUser]) {
				cfg.TakeRedirectTo = "/dashboard"
				cfg.LeaveRedirectTo = "/admin/users"
			}),
		},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Web.Append(auth.Session[exampleUser]{})
		},
		Listeners: []laravel.Listener{
			laravel.Listen(func(_ context.Context, e laravelimpersonate.TakeImpersonation) error {
				fmt.Printf("impersonate: %s -> %s\n", e.Impersonator.AuthIdentifier(), e.Impersonated.AuthIdentifier())
				return nil
			}),
		},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				laravelimpersonate.Routes[exampleUser](route)
				route.Middleware(laravelimpersonate.ProtectFromImpersonation{}).
					Get("/billing", func(*web.Request) *web.Response {
						return web.Text("Billing settings")
					})
			},
		},
	}
	_ = opts
}
