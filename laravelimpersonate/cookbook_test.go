package laravelimpersonate_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-impersonate"
	"github.com/bowerbird-si/laravel-go-impersonate/laravelimpersonate"
)

// TestCookbookCustomTakeAndAuditTrail compiles and exercises the custom
// handler, SetLeaveRedirectTo, ProtectFromImpersonation, and audit listener
// recipes documented in docs/cookbook.md.
func TestCookbookCustomTakeAndAuditTrail(t *testing.T) {
	t.Parallel()
	users := newTestUserStore()
	var auditEvents []string

	app, err := laravel.New(laravel.Options{
		Env: config.NewEnv(map[string]string{
			"APP_ENV":        "testing",
			"APP_KEY":        testAppKey(),
			"APP_URL":        "https://app.example.test",
			"SESSION_DRIVER": "memory",
		}),
		Users: []laravel.UserProvider{laravel.Users[testUser](users)},
		Packages: []laravel.Package{
			laravelimpersonate.New[testUser](func(cfg *laravelimpersonate.Config[testUser]) {
				cfg.Users = users
			}),
		},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Web.Append(auth.Session[testUser]{})
		},
		Listeners: []laravel.Listener{
			laravel.Listen(func(_ context.Context, e laravelimpersonate.TakeImpersonation) error {
				auditEvents = append(auditEvents, "take:"+e.Impersonator.AuthIdentifier()+"->"+e.Impersonated.AuthIdentifier())
				return nil
			}),
			laravel.Listen(func(_ context.Context, e laravelimpersonate.LeaveImpersonation) error {
				targetID := ""
				if e.Impersonated != nil {
					targetID = e.Impersonated.AuthIdentifier()
				}
				auditEvents = append(auditEvents, "leave:"+e.Impersonator.AuthIdentifier()+"<-"+targetID)
				return nil
			}),
		},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				laravelimpersonate.Routes[testUser](route)
				route.Get("/csrf", func(r *web.Request) *web.Response {
					return web.Text(r.Session().Token())
				})
				route.Post("/test-login/{id}", func(r *web.Request) *web.Response {
					u, _ := users.Find(r.Context(), r.PathValue("id"))
					if err := auth.Login(r, u, false); err != nil {
						return web.Fail(err)
					}
					return web.Text("ok")
				})
				route.Post("/admin/users/{id}/impersonate", func(r *web.Request) *web.Response {
					if err := laravelimpersonate.TakeByID[testUser](r, r.PathValue("id")); err != nil {
						if errors.Is(err, impersonate.ErrUserNotFound) {
							return web.Fail(&web.Error{Status: http.StatusNotFound, Message: "User not found."})
						}
						return web.Fail(&web.Error{Status: http.StatusForbidden, Message: "Impersonation denied."})
					}
					_ = laravelimpersonate.SetLeaveRedirectTo(r, "/admin/users")
					return web.Redirect("/dashboard").WithHeader("Cache-Control", "no-store")
				})
				route.Middleware(laravelimpersonate.ProtectFromImpersonation{Abort: true}).
					Get("/settings/security-keys", func(*web.Request) *web.Response {
						return web.Text("keys")
					})
			},
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}

	b := newBrowser(app)
	tok := b.csrfToken(t)
	b.do(http.MethodPost, "/test-login/1", url.Values{"_token": {tok}}, nil)
	tok = b.csrfToken(t)
	if r := b.do(http.MethodPost, "/admin/users/2/impersonate", url.Values{"_token": {tok}}, nil); r.Code != http.StatusFound || r.Header().Get("Location") != "/dashboard" {
		t.Fatalf("custom take = %d %q", r.Code, r.Header().Get("Location"))
	}
	if r := b.do(http.MethodGet, "/settings/security-keys", nil, nil); r.Code != http.StatusForbidden {
		t.Fatalf("security-keys during impersonation = %d, want 403", r.Code)
	}
	tok = b.csrfToken(t)
	if r := b.do(http.MethodPost, "/impersonate/leave", url.Values{"_token": {tok}}, nil); r.Code != http.StatusFound || r.Header().Get("Location") != "/admin/users" {
		t.Fatalf("leave = %d %q", r.Code, r.Header().Get("Location"))
	}
	if len(auditEvents) != 2 || auditEvents[0] != "take:1->2" || auditEvents[1] != "leave:1<-2" {
		t.Fatalf("auditEvents = %v", auditEvents)
	}
}
