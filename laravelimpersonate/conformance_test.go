package laravelimpersonate_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/urls"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-impersonate"
	"github.com/bowerbird-si/laravel-go-impersonate/laravelimpersonate"
)

type adapterFixtureEnvelope struct {
	Schema int               `json:"schema"`
	Cases  []json.RawMessage `json:"cases"`
}

func loadAdapterFixtureCases(t *testing.T, filename string) []json.RawMessage {
	t.Helper()
	path := filepath.Join("..", "testdata", "conformance", filename)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture %s: %v", path, err)
	}
	var env adapterFixtureEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("unmarshal %s: %v", path, err)
	}
	return env.Cases
}

func TestAdapterConfigDefaultsMatchPHPFixtures(t *testing.T) {
	t.Parallel()
	cases := loadAdapterFixtureCases(t, "config-defaults.json")
	cfg := laravelimpersonate.DefaultConfig[testUser]()

	type configCase struct {
		ID      string `json:"id"`
		Key     string `json:"key"`
		Default string `json:"default"`
	}
	for _, raw := range cases {
		var tc configCase
		if err := json.Unmarshal(raw, &tc); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		t.Run(tc.ID, func(t *testing.T) {
			var got string
			switch tc.Key {
			case "session_key":
				got = cfg.SessionKey
			case "session_guard":
				got = cfg.SessionGuard
			case "session_guard_using":
				got = cfg.SessionGuardUsing
			case "default_impersonator_guard":
				got = cfg.DefaultImpersonatorGuard
			case "take_redirect_to":
				got = cfg.TakeRedirectTo
			case "leave_redirect_to":
				got = cfg.LeaveRedirectTo
			default:
				t.Fatalf("unknown key %q", tc.Key)
			}
			if got != tc.Default {
				t.Fatalf("case %s: adapter default = %q, want %q", tc.ID, got, tc.Default)
			}
		})
	}
}

func TestControllerAndMiddlewareMatchPHPFixtures(t *testing.T) {
	t.Parallel()
	cases := loadAdapterFixtureCases(t, "controller-and-middleware.json")

	type header struct {
		ID string `json:"id"`
	}

	for _, raw := range cases {
		var h header
		if err := json.Unmarshal(raw, &h); err != nil {
			t.Fatalf("unmarshal header: %v", err)
		}
		t.Run(h.ID, func(t *testing.T) {
			switch h.ID {
			case "routes-and-middleware-registered":
				// Deliberate security hardening: routes are POST-only (GET returns 405),
				// and route names "impersonate" and "impersonate.leave" match PHP.
				users := newTestUserStore()
				app, err := laravel.New(laravel.Options{
					Env: config.NewEnv(map[string]string{
						"APP_ENV":        "testing",
						"APP_KEY":        testAppKey(),
						"APP_URL":        "https://app.example.test",
						"SESSION_DRIVER": "memory",
					}),
					Users:    []laravel.UserProvider{laravel.Users[testUser](users)},
					Packages: []laravel.Package{laravelimpersonate.New[testUser](func(cfg *laravelimpersonate.Config[testUser]) { cfg.Users = users })},
					Middleware: func(m *laravel.Middleware, _ *config.Config) {
						m.Web.Append(auth.Session[testUser]{})
					},
					Routes: laravel.Routes{
						Web: func(route *routing.Router, _ *config.Config) {
							laravelimpersonate.Routes[testUser](route)
							route.Get("/route-names", func(r *web.Request) *web.Response {
								takeURL, err1 := urls.Route(r, "impersonate", "id", "2")
								takeGuardURL, err2 := urls.Route(r, "impersonate", "id", "2", "guardName", "admin")
								leaveURL, err3 := urls.Route(r, "impersonate.leave")
								if err1 != nil || err2 != nil || err3 != nil {
									return web.Text("err").WithStatus(http.StatusInternalServerError)
								}
								return web.Text(takeURL + "|" + takeGuardURL + "|" + leaveURL)
							})
						},
					},
				})
				if err != nil {
					t.Fatalf("laravel.New: %v", err)
				}
				b := newBrowser(app)
				rNames := b.do(http.MethodGet, "/route-names", nil, nil)
				if rNames.Code != http.StatusOK || rNames.Body.String() != "https://app.example.test/impersonate/take/2|https://app.example.test/impersonate/take/2/admin|https://app.example.test/impersonate/leave" {
					t.Fatalf("route names = %d %q", rNames.Code, rNames.Body.String())
				}
				if r := b.do(http.MethodGet, "/impersonate/take/2", nil, nil); r.Code != http.StatusMethodNotAllowed || r.Header().Get("Cache-Control") != "no-store" {
					t.Fatalf("GET take status = %d Cache-Control=%q, want 405 no-store", r.Code, r.Header().Get("Cache-Control"))
				}
				if r := b.do(http.MethodGet, "/impersonate/leave", nil, nil); r.Code != http.StatusMethodNotAllowed || r.Header().Get("Cache-Control") != "no-store" {
					t.Fatalf("GET leave status = %d Cache-Control=%q, want 405 no-store", r.Code, r.Header().Get("Cache-Control"))
				}

			case "controller-take-success-default":
				users := newTestUserStore()
				app, _, _ := newTestApp(t, users, nil)
				b := newBrowser(app)
				tok := b.csrfToken(t)
				b.do(http.MethodPost, "/test-login/1", url.Values{"_token": {tok}}, nil)
				tok = b.csrfToken(t)
				r := b.do(http.MethodPost, "/impersonate/take/2", url.Values{"_token": {tok}}, nil)
				if r.Code != http.StatusFound || r.Header().Get("Location") != "/" {
					t.Fatalf("status=%d loc=%q", r.Code, r.Header().Get("Location"))
				}
				if who := b.do(http.MethodGet, "/whoami", nil, nil).Body.String(); who != "user=2 impersonating=true by=1" {
					t.Fatalf("whoami = %q", who)
				}

			case "controller-take-success-custom-uri":
				users := newTestUserStore()
				app, _, _ := newTestApp(t, users, nil, func(cfg *laravelimpersonate.Config[testUser]) {
					cfg.TakeRedirectTo = "/dashboard"
				})
				b := newBrowser(app)
				tok := b.csrfToken(t)
				b.do(http.MethodPost, "/test-login/1", url.Values{"_token": {tok}}, nil)
				tok = b.csrfToken(t)
				r := b.do(http.MethodPost, "/impersonate/take/2", url.Values{"_token": {tok}}, nil)
				if r.Code != http.StatusFound || r.Header().Get("Location") != "/dashboard" {
					t.Fatalf("status=%d loc=%q", r.Code, r.Header().Get("Location"))
				}

			case "controller-take-success-back":
				users := newTestUserStore()
				app, _, _ := newTestApp(t, users, nil, func(cfg *laravelimpersonate.Config[testUser]) {
					cfg.TakeRedirectTo = "back"
				})
				b := newBrowser(app)
				tok := b.csrfToken(t)
				b.do(http.MethodPost, "/test-login/1", url.Values{"_token": {tok}}, nil)
				tok = b.csrfToken(t)
				r := b.do(http.MethodPost, "/impersonate/take/2", url.Values{"_token": {tok}}, map[string]string{
					"Referer": "https://app.example.test/previous",
				})
				if r.Code != http.StatusFound || r.Header().Get("Location") != "/previous" {
					t.Fatalf("status=%d loc=%q", r.Code, r.Header().Get("Location"))
				}

			case "controller-take-self-same-guard-forbidden":
				users := newTestUserStore()
				app, _, _ := newTestApp(t, users, nil)
				b := newBrowser(app)
				tok := b.csrfToken(t)
				b.do(http.MethodPost, "/test-login/1", url.Values{"_token": {tok}}, nil)
				tok = b.csrfToken(t)
				r := b.do(http.MethodPost, "/impersonate/take/1/web", url.Values{"_token": {tok}}, nil)
				if r.Code != http.StatusForbidden {
					t.Fatalf("status=%d, want 403", r.Code)
				}

			case "controller-take-same-id-other-guard-allowed":
				users := newTestUserStore()
				otherUsers := map[string]testUser{
					"1": {ID: "1", Name: "OtherAdmin", Password: "hash-other-1", Admin: true, Impersonable: false},
				}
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
							cfg.RegisterRoutes = true
							cfg.AdditionalGuards = []laravelimpersonate.GuardFactory{
								{
									Name: "otheruser",
									Build: func(r *web.Request) impersonate.Guard {
										return &sessionCustomGuard{name: "otheruser", session: r.Session(), users: otherUsers}
									},
								},
							}
						}),
					},
					Middleware: func(m *laravel.Middleware, _ *config.Config) {
						m.Web.Append(auth.Session[testUser]{})
					},
					Routes: laravel.Routes{
						Web: func(route *routing.Router, _ *config.Config) {
							route.Get("/csrf", func(r *web.Request) *web.Response { return web.Text(r.Session().Token()) })
							route.Post("/other-login", func(r *web.Request) *web.Response {
								r.Session().Put("_auth.otheruser.id", "1")
								return web.Text("ok")
							})
							route.Get("/check", func(r *web.Request) *web.Response {
								g1, _ := laravelimpersonate.ImpersonatorGuardName(r)
								g2, _ := laravelimpersonate.ImpersonatorGuardUsingName(r)
								return web.Text(auth.ID(r) + "|" + g1 + "|" + g2)
							})
						},
					},
				})
				if err != nil {
					t.Fatalf("laravel.New: %v", err)
				}
				b := newBrowser(app)
				tok := b.csrfToken(t)
				b.do(http.MethodPost, "/other-login", url.Values{"_token": {tok}}, nil)
				tok = b.csrfToken(t)
				r := b.do(http.MethodPost, "/impersonate/take/1/web", url.Values{"_token": {tok}}, nil)
				if r.Code != http.StatusFound || r.Header().Get("Location") != "/" {
					t.Fatalf("same-id cross-guard take = %d %q", r.Code, r.Header().Get("Location"))
				}
				if got := b.do(http.MethodGet, "/check", nil, nil).Body.String(); got != "1|otheruser|web" {
					t.Fatalf("check = %q, want 1|otheruser|web", got)
				}

			case "controller-take-nested-forbidden":
				users := newTestUserStore()
				app, _, _ := newTestApp(t, users, nil)
				b := newBrowser(app)
				tok := b.csrfToken(t)
				b.do(http.MethodPost, "/test-login/1", url.Values{"_token": {tok}}, nil)
				tok = b.csrfToken(t)
				b.do(http.MethodPost, "/impersonate/take/2", url.Values{"_token": {tok}}, nil)
				tok = b.csrfToken(t)
				r := b.do(http.MethodPost, "/impersonate/take/3", url.Values{"_token": {tok}}, nil)
				if r.Code != http.StatusForbidden {
					t.Fatalf("nested status=%d, want 403", r.Code)
				}

			case "controller-take-cannot-impersonate-forbidden":
				users := newTestUserStore()
				app, _, _ := newTestApp(t, users, nil)
				b := newBrowser(app)
				tok := b.csrfToken(t)
				b.do(http.MethodPost, "/test-login/2", url.Values{"_token": {tok}}, nil)
				tok = b.csrfToken(t)
				r := b.do(http.MethodPost, "/impersonate/take/1", url.Values{"_token": {tok}}, nil)
				if r.Code != http.StatusForbidden {
					t.Fatalf("cannot-impersonate status=%d, want 403", r.Code)
				}

			case "controller-take-cannot-be-impersonated-refused":
				// Go hardens refusal to 403 Forbidden (never enters impersonation).
				users := newTestUserStore()
				app, _, _ := newTestApp(t, users, nil)
				b := newBrowser(app)
				tok := b.csrfToken(t)
				b.do(http.MethodPost, "/test-login/1", url.Values{"_token": {tok}}, nil)
				tok = b.csrfToken(t)
				r := b.do(http.MethodPost, "/impersonate/take/3", url.Values{"_token": {tok}}, nil)
				if r.Code != http.StatusForbidden {
					t.Fatalf("cannot-be-impersonated status=%d, want 403", r.Code)
				}
				if who := b.do(http.MethodGet, "/whoami", nil, nil).Body.String(); who != "user=1 impersonating=false by=" {
					t.Fatalf("whoami = %q", who)
				}

			case "controller-take-target-not-found":
				users := newTestUserStore()
				app, _, _ := newTestApp(t, users, nil)
				b := newBrowser(app)
				tok := b.csrfToken(t)
				b.do(http.MethodPost, "/test-login/1", url.Values{"_token": {tok}}, nil)
				tok = b.csrfToken(t)
				r := b.do(http.MethodPost, "/impersonate/take/"+strconv.Itoa(999), url.Values{"_token": {tok}}, nil)
				if r.Code != http.StatusNotFound {
					t.Fatalf("not-found status=%d, want 404", r.Code)
				}

			case "controller-leave-not-impersonating-forbidden":
				users := newTestUserStore()
				app, _, _ := newTestApp(t, users, nil)
				b := newBrowser(app)
				tok := b.csrfToken(t)
				b.do(http.MethodPost, "/test-login/1", url.Values{"_token": {tok}}, nil)
				tok = b.csrfToken(t)
				r := b.do(http.MethodPost, "/impersonate/leave", url.Values{"_token": {tok}}, nil)
				if r.Code != http.StatusForbidden {
					t.Fatalf("leave not-impersonating status=%d, want 403", r.Code)
				}

			case "controller-leave-success-default":
				users := newTestUserStore()
				app, _, _ := newTestApp(t, users, nil)
				b := newBrowser(app)
				tok := b.csrfToken(t)
				b.do(http.MethodPost, "/test-login/1", url.Values{"_token": {tok}}, nil)
				tok = b.csrfToken(t)
				b.do(http.MethodPost, "/impersonate/take/2", url.Values{"_token": {tok}}, nil)
				tok = b.csrfToken(t)
				r := b.do(http.MethodPost, "/impersonate/leave", url.Values{"_token": {tok}}, nil)
				if r.Code != http.StatusFound || r.Header().Get("Location") != "/" {
					t.Fatalf("leave default = %d %q", r.Code, r.Header().Get("Location"))
				}

			case "controller-leave-success-back":
				users := newTestUserStore()
				app, _, _ := newTestApp(t, users, nil, func(cfg *laravelimpersonate.Config[testUser]) {
					cfg.LeaveRedirectTo = "back"
				})
				b := newBrowser(app)
				tok := b.csrfToken(t)
				b.do(http.MethodPost, "/test-login/1", url.Values{"_token": {tok}}, nil)
				tok = b.csrfToken(t)
				b.do(http.MethodPost, "/impersonate/take/2", url.Values{"_token": {tok}}, nil)
				tok = b.csrfToken(t)
				r := b.do(http.MethodPost, "/impersonate/leave", url.Values{"_token": {tok}}, map[string]string{
					"Referer": "https://app.example.test/previous",
				})
				if r.Code != http.StatusFound || r.Header().Get("Location") != "/previous" {
					t.Fatalf("leave back = %d %q", r.Code, r.Header().Get("Location"))
				}

			case "controller-leave-success-session-override":
				users := newTestUserStore()
				app, _, _ := newTestApp(t, users, nil)
				b := newBrowser(app)
				tok := b.csrfToken(t)
				b.do(http.MethodPost, "/test-login/1", url.Values{"_token": {tok}}, nil)
				tok = b.csrfToken(t)
				b.do(http.MethodPost, "/impersonate/take/2", url.Values{"_token": {tok}}, nil)
				tok = b.csrfToken(t)
				b.do(http.MethodPost, "/set-leave-redirect", url.Values{"_token": {tok}}, nil)
				r := b.do(http.MethodPost, "/impersonate/leave", url.Values{"_token": {tok}}, nil)
				if r.Code != http.StatusFound || r.Header().Get("Location") != "/custom-after-leave" {
					t.Fatalf("leave override = %d %q", r.Code, r.Header().Get("Location"))
				}

			case "middleware-protect-allows-when-not-impersonating":
				users := newTestUserStore()
				app, _, _ := newTestApp(t, users, nil)
				b := newBrowser(app)
				tok := b.csrfToken(t)
				b.do(http.MethodPost, "/test-login/1", url.Values{"_token": {tok}}, nil)
				r := b.do(http.MethodGet, "/billing", nil, nil)
				if r.Code != http.StatusOK || r.Body.String() != "private-billing" {
					t.Fatalf("middleware allow = %d %q", r.Code, r.Body.String())
				}

			case "middleware-protect-blocks-when-impersonating":
				users := newTestUserStore()
				app, _, _ := newTestApp(t, users, nil)
				b := newBrowser(app)
				tok := b.csrfToken(t)
				b.do(http.MethodPost, "/test-login/1", url.Values{"_token": {tok}}, nil)
				tok = b.csrfToken(t)
				b.do(http.MethodPost, "/impersonate/take/2", url.Values{"_token": {tok}}, nil)
				r := b.do(http.MethodGet, "/billing", nil, map[string]string{
					"Referer": "https://app.example.test/previous",
				})
				if r.Code != http.StatusFound || !strings.HasSuffix(r.Header().Get("Location"), "/previous") {
					t.Fatalf("middleware block = %d %q", r.Code, r.Header().Get("Location"))
				}

			default:
				t.Fatalf("unhandled controller-and-middleware fixture case %q", h.ID)
			}
		})
	}
}

func TestHTTPLeaveFailsClosedWhenImpersonatorPasswordChanges(t *testing.T) {
	t.Parallel()
	users := newTestUserStore()
	app, _, _ := newTestApp(t, users, nil)
	b := newBrowser(app)

	tok := b.csrfToken(t)
	b.do(http.MethodPost, "/test-login/1", url.Values{"_token": {tok}}, nil)
	tok = b.csrfToken(t)
	if r := b.do(http.MethodPost, "/impersonate/take/2", url.Values{"_token": {tok}}, nil); r.Code != http.StatusFound {
		t.Fatalf("take = %d", r.Code)
	}

	// Change admin password hash out of band while impersonating member.
	users.mu.Lock()
	adm := users.byID["1"]
	adm.Password = "hash-admin-rotated"
	users.byID["1"] = adm
	users.mu.Unlock()

	tok = b.csrfToken(t)
	if r := b.do(http.MethodPost, "/impersonate/leave", url.Values{"_token": {tok}}, nil); r.Code != http.StatusForbidden {
		t.Fatalf("leave after password change = %d, want 403", r.Code)
	}
	if who := b.do(http.MethodGet, "/whoami", nil, nil).Body.String(); who != "guest" {
		t.Fatalf("expected fail-closed guest state after credential change, got %q", who)
	}
}
