package laravelimpersonate_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/session"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-impersonate"
	"github.com/bowerbird-si/laravel-go-impersonate/laravelimpersonate"
)

type testUser struct {
	ID            string
	Name          string
	Email         string
	Password      string
	RememberToken string
	Admin         bool
	Impersonable  bool
}

func (u testUser) AuthIdentifier() string    { return u.ID }
func (u testUser) AuthPassword() string      { return u.Password }
func (u testUser) AuthRememberToken() string { return u.RememberToken }
func (u testUser) CanImpersonate() bool      { return u.Admin }
func (u testUser) CanBeImpersonated() bool   { return u.Impersonable }

type testUserStore struct {
	auth.ModelUsers[testUser]
	mu             sync.Mutex
	byID           map[string]testUser
	rememberWrites int
}

func newTestUserStore() *testUserStore {
	return &testUserStore{
		byID: map[string]testUser{
			"1": {
				ID:            "1",
				Name:          "Admin",
				Email:         "admin@example.test",
				Password:      "hash-admin-1",
				RememberToken: "admin-remember-token",
				Admin:         true,
				Impersonable:  true,
			},
			"2": {
				ID:            "2",
				Name:          "Member",
				Email:         "member@example.test",
				Password:      "hash-member-2",
				RememberToken: "member-remember-token",
				Admin:         false,
				Impersonable:  true,
			},
			"3": {
				ID:            "3",
				Name:          "SuperAdmin",
				Email:         "superadmin@example.test",
				Password:      "hash-super-3",
				RememberToken: "super-remember-token",
				Admin:         true,
				Impersonable:  false,
			},
		},
	}
}

func (s *testUserStore) Find(_ context.Context, id string) (*testUser, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.byID[id]
	if !ok {
		return nil, nil
	}
	return &u, nil
}

func (s *testUserStore) UpdateRememberToken(_ context.Context, user *testUser, token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rememberWrites++
	if u, ok := s.byID[user.ID]; ok {
		u.RememberToken = token
		s.byID[user.ID] = u
	}
	return nil
}

func (s *testUserStore) Delete(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.byID, id)
}

func testAppKey() string {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	return "base64:" + base64.StdEncoding.EncodeToString(key)
}

type testBrowser struct {
	app     *laravel.App
	cookies map[string]*http.Cookie
}

func newBrowser(app *laravel.App) *testBrowser {
	return &testBrowser{
		app:     app,
		cookies: map[string]*http.Cookie{},
	}
}

func (b *testBrowser) do(method, path string, form url.Values, headers map[string]string) *httptest.ResponseRecorder {
	var body string
	if form != nil {
		body = form.Encode()
	}
	req := httptest.NewRequest(method, "https://app.example.test"+path, strings.NewReader(body))
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	for _, c := range b.cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	b.app.ServeHTTP(rec, req)
	for _, c := range rec.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c
		}
	}
	return rec
}

func (b *testBrowser) csrfToken(t *testing.T) string {
	t.Helper()
	rec := b.do(http.MethodGet, "/csrf", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /csrf returned %d: %s", rec.Code, rec.Body.String())
	}
	return strings.TrimSpace(rec.Body.String())
}

func newTestApp(
	t *testing.T,
	users *testUserStore,
	envOverrides map[string]string,
	pkgOpts ...func(*laravelimpersonate.Config[testUser]),
) (*laravel.App, *[]laravelimpersonate.TakeImpersonation, *[]laravelimpersonate.LeaveImpersonation) {
	t.Helper()

	var takes []laravelimpersonate.TakeImpersonation
	var leaves []laravelimpersonate.LeaveImpersonation
	var mu sync.Mutex

	envMap := map[string]string{
		"APP_ENV":        "testing",
		"APP_KEY":        testAppKey(),
		"APP_URL":        "https://app.example.test",
		"SESSION_DRIVER": "memory",
	}
	for k, v := range envOverrides {
		envMap[k] = v
	}

	opts := append([]func(*laravelimpersonate.Config[testUser]){
		func(cfg *laravelimpersonate.Config[testUser]) {
			cfg.Users = users
		},
	}, pkgOpts...)

	viewsFS := fstest.MapFS{
		"impersonate.html": &fstest.MapFile{
			Data: []byte(`{{if impersonating}}LEAVING{{end}}|{{if canImpersonate}}CAN_TAKE{{end}}|{{if canBeImpersonated .Target}}CAN_TARGET{{end}}`),
		},
	}

	app, err := laravel.New(laravel.Options{
		Env:      config.NewEnv(envMap),
		Users:    []laravel.UserProvider{laravel.Users[testUser](users)},
		Views:    viewsFS,
		Packages: []laravel.Package{laravelimpersonate.New[testUser](opts...)},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Web.Append(auth.Session[testUser]{})
		},
		Listeners: []laravel.Listener{
			laravel.Listen(func(_ context.Context, e laravelimpersonate.TakeImpersonation) error {
				mu.Lock()
				takes = append(takes, e)
				mu.Unlock()
				return nil
			}),
			laravel.Listen(func(_ context.Context, e laravelimpersonate.LeaveImpersonation) error {
				mu.Lock()
				leaves = append(leaves, e)
				mu.Unlock()
				return nil
			}),
		},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Get("/login", func(*web.Request) *web.Response {
					return web.Text("login")
				}).Name("login")
				route.Get("/dashboard", func(*web.Request) *web.Response {
					return web.Text("dashboard")
				}).Name("dashboard")
				route.Get("/csrf", func(r *web.Request) *web.Response {
					return web.Text(r.Session().Token())
				})
				route.Get("/session-id", func(r *web.Request) *web.Response {
					return web.Text(r.Session().ID())
				})
				route.Post("/test-login/{id}", func(r *web.Request) *web.Response {
					u, _ := users.Find(r.Context(), r.PathValue("id"))
					if u == nil {
						return web.Text("missing").WithStatus(http.StatusNotFound)
					}
					remember := r.URL.Query().Get("remember") == "1"
					if err := auth.Login(r, u, remember); err != nil {
						return web.Fail(err)
					}
					return web.Text("ok")
				})
				route.Post("/logout", func(r *web.Request) *web.Response { auth.Logout(r); return web.Text("ok") })
				route.Post("/logout-device", func(r *web.Request) *web.Response { auth.LogoutCurrentDevice(r); return web.Text("ok") })
				route.Post("/rotate", func(r *web.Request) *web.Response {
					r.Session().Regenerate()
					return web.Text(fmt.Sprint(laravelimpersonate.IsImpersonating(r)))
				})
				route.Get("/whoami", func(r *web.Request) *web.Response {
					u := auth.User[testUser](r)
					if u == nil {
						return web.Text("guest")
					}
					impID, _ := laravelimpersonate.ImpersonatorID(r)
					return web.Text(fmt.Sprintf("user=%s impersonating=%v by=%s", u.ID, laravelimpersonate.IsImpersonating(r), impID))
				})
				route.Get("/view-check/{id}", func(r *web.Request) *web.Response {
					target, _ := users.Find(r.Context(), r.PathValue("id"))
					return web.View("impersonate", map[string]any{"Target": target})
				})
				route.Post("/set-leave-redirect", func(r *web.Request) *web.Response {
					if err := laravelimpersonate.SetLeaveRedirectTo(r, "/custom-after-leave"); err != nil {
						return web.Fail(err)
					}
					return web.Text("ok")
				})
				route.Post("/clear", func(r *web.Request) *web.Response {
					laravelimpersonate.Clear(r)
					return web.Text("cleared")
				})
				route.Middleware(laravelimpersonate.ProtectFromImpersonation{}).Get("/billing", func(*web.Request) *web.Response {
					return web.Text("private-billing")
				})
				route.Middleware(laravelimpersonate.ProtectFromImpersonation{Abort: true}).Get("/billing-abort", func(*web.Request) *web.Response {
					return web.Text("private-billing-abort")
				})
				laravelimpersonate.Routes[testUser](route)
			},
			Bare: func(route *routing.Router, _ *config.Config) {
				route.Middleware(laravelimpersonate.ProtectFromImpersonation{}).Get("/bare-protected", func(*web.Request) *web.Response {
					return web.Text("should-not-reach")
				})
			},
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	return app, &takes, &leaves
}

func TestPostCSRFTakeLeaveRegenerationEventsAndRememberCookie(t *testing.T) {
	t.Parallel()
	users := newTestUserStore()
	app, takes, leaves := newTestApp(t, users, nil, func(cfg *laravelimpersonate.Config[testUser]) {
		cfg.TakeRedirectTo = "dashboard"
	})
	b := newBrowser(app)

	// 1. Sign in as admin with remember=1.
	token0 := b.csrfToken(t)
	rec := b.do(http.MethodPost, "/test-login/1?remember=1", url.Values{"_token": {token0}}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", rec.Code, rec.Body.String())
	}
	if _, ok := b.cookies["remember_web"]; !ok {
		t.Fatal("expected remember_web cookie after login with remember=1")
	}

	// 2. GET take and GET leave must be rejected with 405 Method Not Allowed (CSRF hardening).
	if r := b.do(http.MethodGet, "/impersonate/take/2", nil, nil); r.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET take status = %d, want 405", r.Code)
	}
	if r := b.do(http.MethodGet, "/impersonate/leave", nil, nil); r.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET leave status = %d, want 405", r.Code)
	}

	// 3. POST take without CSRF token must be rejected with 403.
	if r := b.do(http.MethodPost, "/impersonate/take/2", nil, nil); r.Code != http.StatusForbidden {
		t.Fatalf("POST take without CSRF status = %d, want 403", r.Code)
	}

	// Record session ID and CSRF token before Take.
	sessBefore := b.do(http.MethodGet, "/session-id", nil, nil).Body.String()
	token1 := b.csrfToken(t)

	// 4. POST take with valid CSRF token succeeds, redirects to named route "dashboard".
	rec = b.do(http.MethodPost, "/impersonate/take/2", url.Values{"_token": {token1}}, nil)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/dashboard" {
		t.Fatalf("POST take = %d Location=%q, want 302 /dashboard", rec.Code, rec.Header().Get("Location"))
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", rec.Header().Get("Cache-Control"))
	}

	// Remember cookie must be removed from browser while impersonating.
	if _, stillHas := b.cookies["remember_web"]; stillHas {
		t.Fatal("expected remember_web cookie expired/forgotten during impersonation")
	}

	// Session ID and CSRF token must both have been regenerated.
	sessDuring := b.do(http.MethodGet, "/session-id", nil, nil).Body.String()
	token2 := b.csrfToken(t)
	if sessDuring == sessBefore {
		t.Fatalf("session ID was not regenerated on Take (%q)", sessDuring)
	}
	if token2 == token1 {
		t.Fatalf("CSRF token was not regenerated on Take (%q)", token2)
	}

	// Old CSRF token must be rejected on Leave.
	if r := b.do(http.MethodPost, "/impersonate/leave", url.Values{"_token": {token1}}, nil); r.Code != http.StatusForbidden {
		t.Fatalf("POST leave with stale CSRF token status = %d, want 403", r.Code)
	}

	// Active user is now Member (ID 2), impersonating by Admin (ID 1).
	who := b.do(http.MethodGet, "/whoami", nil, nil).Body.String()
	if who != "user=2 impersonating=true by=1" {
		t.Fatalf("whoami during impersonation = %q", who)
	}

	// Remember tokens in user store must NOT have been rotated by Take.
	if users.rememberWrites != 0 {
		t.Fatalf("Take rotated remember_token %d times, want 0", users.rememberWrites)
	}

	// Set one-shot leave redirect override.
	if r := b.do(http.MethodPost, "/set-leave-redirect", url.Values{"_token": {token2}}, nil); r.Code != http.StatusOK {
		t.Fatalf("set-leave-redirect = %d", r.Code)
	}

	// 5. POST leave with valid CSRF token AND attacker-supplied id=3 parameter:
	// must ignore attacker parameter and restore Admin (ID 1) ONLY.
	rec = b.do(http.MethodPost, "/impersonate/leave?id=3", url.Values{"_token": {token2}, "id": {"3"}, "impersonated_by": {"3"}}, nil)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/custom-after-leave" {
		t.Fatalf("POST leave = %d Location=%q, want 302 /custom-after-leave", rec.Code, rec.Header().Get("Location"))
	}

	// Session ID and CSRF token must be regenerated again on Leave.
	sessAfter := b.do(http.MethodGet, "/session-id", nil, nil).Body.String()
	token3 := b.csrfToken(t)
	if sessAfter == sessDuring || token3 == token2 {
		t.Fatal("session ID and CSRF token must regenerate on Leave")
	}

	// Restored user is Admin (ID 1), not impersonating.
	who = b.do(http.MethodGet, "/whoami", nil, nil).Body.String()
	if who != "user=1 impersonating=false by=" {
		t.Fatalf("whoami after leave = %q", who)
	}

	// Remember cookie must be restored on the browser and actually restore Admin
	// if the session cookie is dropped!
	if _, restored := b.cookies["remember_web"]; !restored {
		t.Fatal("expected remember_web cookie restored after Leave")
	}
	for name := range b.cookies {
		if name != "remember_web" {
			delete(b.cookies, name)
		}
	}
	whoFromRemember := b.do(http.MethodGet, "/whoami", nil, nil).Body.String()
	if whoFromRemember != "user=1 impersonating=false by=" {
		t.Fatalf("expected restored remember_web cookie to re-authenticate admin, got %q", whoFromRemember)
	}

	// Events dispatched once each.
	if len(*takes) != 1 || (*takes)[0].Impersonator.AuthIdentifier() != "1" || (*takes)[0].Impersonated.AuthIdentifier() != "2" {
		t.Fatalf("unexpected TakeImpersonation events: %+v", *takes)
	}
	if len(*leaves) != 1 || (*leaves)[0].Impersonator.AuthIdentifier() != "1" || (*leaves)[0].Impersonated.AuthIdentifier() != "2" {
		t.Fatalf("unexpected LeaveImpersonation events: %+v", *leaves)
	}
	if users.rememberWrites != 0 {
		t.Fatalf("Leave rotated remember_token %d times, want 0", users.rememberWrites)
	}
}

func TestSecurityPoliciesSelfNestedDeletedAndMiddleware(t *testing.T) {
	t.Parallel()
	users := newTestUserStore()
	app, _, _ := newTestApp(t, users, nil)

	// Guest POST take redirects to login (browser) or 401 (JSON).
	guest := newBrowser(app)
	guestTok := guest.csrfToken(t)
	if r := guest.do(http.MethodPost, "/impersonate/take/2", url.Values{"_token": {guestTok}}, nil); r.Code != http.StatusFound || !strings.HasSuffix(r.Header().Get("Location"), "/login") {
		t.Fatalf("guest browser take = %d %q", r.Code, r.Header().Get("Location"))
	}
	if r := guest.do(http.MethodPost, "/impersonate/take/2", url.Values{"_token": {guestTok}}, map[string]string{"Accept": "application/json"}); r.Code != http.StatusUnauthorized {
		t.Fatalf("guest JSON take = %d, want 401", r.Code)
	}

	// Non-admin member cannot impersonate anyone.
	mem := newBrowser(app)
	tok := mem.csrfToken(t)
	mem.do(http.MethodPost, "/test-login/2", url.Values{"_token": {tok}}, nil)
	tok = mem.csrfToken(t)
	if r := mem.do(http.MethodPost, "/impersonate/take/1", url.Values{"_token": {tok}}, nil); r.Code != http.StatusForbidden {
		t.Fatalf("non-admin take = %d, want 403", r.Code)
	}

	// Admin cannot self-impersonate, cannot impersonate SuperAdmin (CanBeImpersonated=false), gets 404 on unknown user.
	adm := newBrowser(app)
	tok = adm.csrfToken(t)
	adm.do(http.MethodPost, "/test-login/1", url.Values{"_token": {tok}}, nil)
	tok = adm.csrfToken(t)
	if r := adm.do(http.MethodPost, "/impersonate/take/1", url.Values{"_token": {tok}}, nil); r.Code != http.StatusForbidden {
		t.Fatalf("self take = %d, want 403", r.Code)
	}
	if r := adm.do(http.MethodPost, "/impersonate/take/3", url.Values{"_token": {tok}}, nil); r.Code != http.StatusForbidden {
		t.Fatalf("protected target take = %d, want 403", r.Code)
	}
	if r := adm.do(http.MethodPost, "/impersonate/take/999", url.Values{"_token": {tok}}, nil); r.Code != http.StatusNotFound {
		t.Fatalf("missing target take = %d, want 404", r.Code)
	}
	// Leave when not impersonating -> 403.
	if r := adm.do(http.MethodPost, "/impersonate/leave", url.Values{"_token": {tok}}, nil); r.Code != http.StatusForbidden {
		t.Fatalf("leave when not impersonating = %d, want 403", r.Code)
	}

	// ProtectFromImpersonation allows non-impersonating user.
	if r := adm.do(http.MethodGet, "/billing", nil, nil); r.Code != http.StatusOK || r.Body.String() != "private-billing" {
		t.Fatalf("billing before impersonation = %d %q", r.Code, r.Body.String())
	}

	// Start impersonating member (ID 2).
	if r := adm.do(http.MethodPost, "/impersonate/take/2", url.Values{"_token": {tok}}, nil); r.Code != http.StatusFound {
		t.Fatalf("admin take member = %d", r.Code)
	}
	tok = adm.csrfToken(t)

	// Nested impersonation rejected with 403.
	if r := adm.do(http.MethodPost, "/impersonate/take/1", url.Values{"_token": {tok}}, nil); r.Code != http.StatusForbidden {
		t.Fatalf("nested take = %d, want 403", r.Code)
	}

	// ProtectFromImpersonation blocks browser request and neutralizes off-site Referer!
	r := adm.do(http.MethodGet, "/billing", nil, map[string]string{"Referer": "https://evil.example/phish"})
	if r.Code != http.StatusFound || strings.Contains(r.Header().Get("Location"), "evil.example") {
		t.Fatalf("ProtectFromImpersonation open redirect or wrong status: %d %q", r.Code, r.Header().Get("Location"))
	}
	// JSON request to protected route gets 403.
	if r := adm.do(http.MethodGet, "/billing", nil, map[string]string{"Accept": "application/json"}); r.Code != http.StatusForbidden {
		t.Fatalf("ProtectFromImpersonation JSON = %d, want 403", r.Code)
	}
	// Abort: true gets 403 even for browser.
	if r := adm.do(http.MethodGet, "/billing-abort", nil, nil); r.Code != http.StatusForbidden {
		t.Fatalf("ProtectFromImpersonation Abort = %d, want 403", r.Code)
	}
	// Bare route without session fails closed with 403.
	if r := adm.do(http.MethodGet, "/bare-protected", nil, nil); r.Code != http.StatusForbidden {
		t.Fatalf("ProtectFromImpersonation without session = %d, want 403", r.Code)
	}

	// Delete admin account while impersonating member -> Leave must fail closed and log out.
	users.Delete("1")
	if r := adm.do(http.MethodPost, "/impersonate/leave", url.Values{"_token": {tok}}, nil); r.Code != http.StatusForbidden {
		t.Fatalf("leave after deleted impersonator = %d, want 403", r.Code)
	}
	if who := adm.do(http.MethodGet, "/whoami", nil, nil).Body.String(); who != "guest" {
		t.Fatalf("expected fail-closed logout after deleted impersonator, got %q", who)
	}
}

func TestViewFuncsAndClear(t *testing.T) {
	t.Parallel()
	users := newTestUserStore()
	app, _, _ := newTestApp(t, users, nil)
	b := newBrowser(app)

	tok := b.csrfToken(t)
	b.do(http.MethodPost, "/test-login/1", url.Values{"_token": {tok}}, nil)

	// As admin viewing member (ID 2): not impersonating, canImpersonate=true, canBeImpersonated(2)=true.
	if body := b.do(http.MethodGet, "/view-check/2", nil, nil).Body.String(); body != "|CAN_TAKE|CAN_TARGET" {
		t.Fatalf("view before take = %q, want |CAN_TAKE|CAN_TARGET", body)
	}
	// As admin viewing self (ID 1): canBeImpersonated(self)=false.
	if body := b.do(http.MethodGet, "/view-check/1", nil, nil).Body.String(); body != "|CAN_TAKE|" {
		t.Fatalf("view self = %q, want |CAN_TAKE|", body)
	}

	tok = b.csrfToken(t)
	b.do(http.MethodPost, "/impersonate/take/2", url.Values{"_token": {tok}}, nil)

	// While impersonating member (ID 2): impersonating=true, canImpersonate=false, canBeImpersonated(2)=false.
	if body := b.do(http.MethodGet, "/view-check/2", nil, nil).Body.String(); body != "LEAVING||" {
		t.Fatalf("view while impersonating = %q, want LEAVING||", body)
	}

	// Clear wipes impersonation keys cleanly.
	tok = b.csrfToken(t)
	b.do(http.MethodPost, "/clear", url.Values{"_token": {tok}}, nil)
	if who := b.do(http.MethodGet, "/whoami", nil, nil).Body.String(); who != "user=2 impersonating=false by=" {
		t.Fatalf("whoami after Clear = %q", who)
	}
}

func TestConfigEnvAndInvalidConfigRejected(t *testing.T) {
	t.Parallel()
	users := newTestUserStore()

	// Valid env overrides.
	app, _, _ := newTestApp(t, users, map[string]string{
		"IMPERSONATE_SESSION_KEY":       "custom_by",
		"IMPERSONATE_TAKE_REDIRECT_TO":  "/after-take",
		"IMPERSONATE_LEAVE_REDIRECT_TO": "/after-leave",
	})
	b := newBrowser(app)
	tok := b.csrfToken(t)
	b.do(http.MethodPost, "/test-login/1", url.Values{"_token": {tok}}, nil)
	tok = b.csrfToken(t)
	r := b.do(http.MethodPost, "/impersonate/take/2", url.Values{"_token": {tok}}, nil)
	if r.Code != http.StatusFound || r.Header().Get("Location") != "/after-take" {
		t.Fatalf("custom take redirect = %d %q", r.Code, r.Header().Get("Location"))
	}

	// Invalid redirect in env fails startup cleanly.
	_, err := laravel.New(laravel.Options{
		Env: config.NewEnv(map[string]string{
			"APP_ENV":                      "testing",
			"APP_KEY":                      testAppKey(),
			"SESSION_DRIVER":               "memory",
			"IMPERSONATE_TAKE_REDIRECT_TO": "https://evil.example/phish",
		}),
		Packages: []laravel.Package{laravelimpersonate.New[testUser]()},
	})
	if !errors.Is(err, impersonate.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig on unsafe env redirect, got %v", err)
	}
}

type sessionCustomGuard struct {
	name    string
	session *session.Session
	users   map[string]testUser
}

func (g *sessionCustomGuard) key() string { return "_auth." + g.name + ".id" }

func (g *sessionCustomGuard) Name() string { return g.name }

func (g *sessionCustomGuard) Check(_ context.Context) bool {
	id, ok := g.session.Value[string](g.key())
	if !ok || id == "" {
		return false
	}
	_, exists := g.users[id]
	return exists
}

func (g *sessionCustomGuard) User(_ context.Context) impersonate.User {
	id, ok := g.session.Value[string](g.key())
	if !ok || id == "" {
		return nil
	}
	u, exists := g.users[id]
	if !exists {
		return nil
	}
	return u
}

func (g *sessionCustomGuard) FindUserByID(_ context.Context, id string) (impersonate.User, error) {
	u, exists := g.users[id]
	if !exists {
		return nil, impersonate.ErrUserNotFound
	}
	return u, nil
}

func (g *sessionCustomGuard) QuietLogin(_ context.Context, u impersonate.User) error {
	g.session.Put(g.key(), u.AuthIdentifier())
	return nil
}

func (g *sessionCustomGuard) QuietLogout(_ context.Context) error {
	g.session.Forget(g.key())
	return nil
}

func TestMultiGuardHTTPFlowAndAutoRoutes(t *testing.T) {
	t.Parallel()
	users := newTestUserStore()
	adminUsers := map[string]testUser{
		"adm-1": {
			ID:           "adm-1",
			Name:         "BackofficeAdmin",
			Email:        "backoffice@example.test",
			Password:     "hash-bo-1",
			Admin:        true,
			Impersonable: false,
		},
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
						Name: "admin",
						Build: func(r *web.Request) impersonate.Guard {
							return &sessionCustomGuard{name: "admin", session: r.Session(), users: adminUsers}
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
				route.Get("/csrf", func(r *web.Request) *web.Response {
					return web.Text(r.Session().Token())
				})
				route.Post("/admin-login", func(r *web.Request) *web.Response {
					r.Session().Put("_auth.admin.id", "adm-1")
					return web.Text("ok")
				})
				route.Get("/state", func(r *web.Request) *web.Response {
					adminID, _ := r.Session().Value[string]("_auth.admin.id")
					webID := auth.ID(r)
					gOrig, _ := laravelimpersonate.ImpersonatorGuardName(r)
					gUse, _ := laravelimpersonate.ImpersonatorGuardUsingName(r)
					return web.Text(fmt.Sprintf("admin=%s web=%s orig=%s using=%s", adminID, webID, gOrig, gUse))
				})
			},
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}

	b := newBrowser(app)
	tok := b.csrfToken(t)
	if r := b.do(http.MethodPost, "/admin-login", url.Values{"_token": {tok}}, nil); r.Code != http.StatusOK {
		t.Fatalf("admin-login = %d", r.Code)
	}

	// Admin on "admin" guard impersonates Member (ID 2) on "web" guard.
	tok = b.csrfToken(t)
	if r := b.do(http.MethodPost, "/impersonate/take/2/web", url.Values{"_token": {tok}}, nil); r.Code != http.StatusFound {
		t.Fatalf("cross-guard take = %d: %s", r.Code, r.Body.String())
	}
	if state := b.do(http.MethodGet, "/state", nil, nil).Body.String(); state != "admin= web=2 orig=admin using=web" {
		t.Fatalf("state during cross-guard impersonation = %q", state)
	}

	// Leave returns to "admin" guard (adm-1) and logs out "web" guard.
	tok = b.csrfToken(t)
	if r := b.do(http.MethodPost, "/impersonate/leave", url.Values{"_token": {tok}}, nil); r.Code != http.StatusFound {
		t.Fatalf("cross-guard leave = %d: %s", r.Code, r.Body.String())
	}
	if state := b.do(http.MethodGet, "/state", nil, nil).Body.String(); state != "admin=adm-1 web= orig= using=" {
		t.Fatalf("state after cross-guard leave = %q", state)
	}
}

func TestSecurityGateRegressionsHTTP(t *testing.T) {
	t.Parallel()

	t.Run("rejects SESSION_DRIVER=cookie at startup", func(t *testing.T) {
		_, err := laravel.New(laravel.Options{
			Env: config.NewEnv(map[string]string{
				"APP_ENV":        "testing",
				"APP_KEY":        testAppKey(),
				"SESSION_DRIVER": "cookie",
			}),
			Packages: []laravel.Package{laravelimpersonate.New[testUser]()},
		})
		if !errors.Is(err, impersonate.ErrInvalidConfig) {
			t.Fatalf("cookie session driver err = %v, want ErrInvalidConfig", err)
		}
	})

	t.Run("rejects stale CSRF token even with Sec-Fetch-Site same-origin and sets no-store", func(t *testing.T) {
		users := newTestUserStore()
		app, _, _ := newTestApp(t, users, nil)
		b := newBrowser(app)

		tok := b.csrfToken(t)
		b.do(http.MethodPost, "/test-login/1", url.Values{"_token": {tok}}, nil)
		staleTok := b.csrfToken(t)

		// Missing token with Sec-Fetch-Site: same-origin must STILL be rejected!
		rMissing := b.do(http.MethodPost, "/impersonate/take/2", nil, map[string]string{"Sec-Fetch-Site": "same-origin"})
		if rMissing.Code != http.StatusForbidden || rMissing.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("missing token with same-origin = %d Cache-Control=%q, want 403 no-store", rMissing.Code, rMissing.Header().Get("Cache-Control"))
		}

		// Valid take rotates CSRF token.
		if r := b.do(http.MethodPost, "/impersonate/take/2", url.Values{"_token": {staleTok}}, nil); r.Code != http.StatusFound {
			t.Fatalf("take = %d", r.Code)
		}

		// Stale token from before Take with Sec-Fetch-Site: same-origin must be rejected on Leave!
		rStale := b.do(http.MethodPost, "/impersonate/leave", url.Values{"_token": {staleTok}}, map[string]string{"Sec-Fetch-Site": "same-origin"})
		if rStale.Code != http.StatusForbidden || rStale.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("stale token with same-origin = %d Cache-Control=%q, want 403 no-store", rStale.Code, rStale.Header().Get("Cache-Control"))
		}
	})

	t.Run("independent auth.Login during impersonation invalidates Leave even for same user ID", func(t *testing.T) {
		users := newTestUserStore()
		app, _, _ := newTestApp(t, users, nil)
		b := newBrowser(app)

		tok := b.csrfToken(t)
		b.do(http.MethodPost, "/test-login/1", url.Values{"_token": {tok}}, nil)
		tok = b.csrfToken(t)
		if r := b.do(http.MethodPost, "/impersonate/take/2", url.Values{"_token": {tok}}, nil); r.Code != http.StatusFound {
			t.Fatalf("take = %d", r.Code)
		}

		// Independent login as the SAME user ID (2) regenerates session ID.
		tok = b.csrfToken(t)
		if r := b.do(http.MethodPost, "/test-login/2", url.Values{"_token": {tok}}, nil); r.Code != http.StatusOK {
			t.Fatalf("relogin = %d", r.Code)
		}
		tok = b.csrfToken(t)
		if r := b.do(http.MethodPost, "/impersonate/leave", url.Values{"_token": {tok}}, nil); r.Code != http.StatusForbidden {
			t.Fatalf("leave after independent login = %d, want 403", r.Code)
		}
	})

	t.Run("web-to-custom cross-guard clears framework auth.User immediately and remember cookie is sealed in session", func(t *testing.T) {
		users := newTestUserStore()
		adminUsers := map[string]testUser{
			"adm-2": {ID: "adm-2", Name: "CustomTarget", Password: "hash-ct-2", Admin: false, Impersonable: true},
		}
		var webUserInTakeListener string
		var sealedSessionValue string
		var configCloneSafe bool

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
					cfg.RememberPrefix = "custom_remember"
					cfg.RegisterRoutes = true
					cfg.AdditionalGuards = []laravelimpersonate.GuardFactory{
						{
							Name: "admin",
							Build: func(r *web.Request) impersonate.Guard {
								return &sessionCustomGuard{name: "admin", session: r.Session(), users: adminUsers}
							},
						},
					}
				}),
			},
			Middleware: func(m *laravel.Middleware, _ *config.Config) {
				m.Web.Append(auth.Session[testUser]{})
			},
			Listeners: []laravel.Listener{
				laravel.Listen(func(ctx context.Context, _ laravelimpersonate.TakeImpersonation) error {
					if u := auth.User[testUser](ctx); u != nil {
						webUserInTakeListener = u.ID
					} else {
						webUserInTakeListener = "nil"
					}
					return nil
				}),
			},
			Routes: laravel.Routes{
				Web: func(route *routing.Router, _ *config.Config) {
					route.Get("/csrf", func(r *web.Request) *web.Response { return web.Text(r.Session().Token()) })
					route.Post("/test-login/{id}", func(r *web.Request) *web.Response {
						u, _ := users.Find(r.Context(), r.PathValue("id"))
						if err := auth.Login(r, u, true); err != nil {
							return web.Fail(err)
						}
						return web.Text("ok")
					})
					route.Get("/inspect", func(r *web.Request) *web.Response {
						raw := r.Session().Get("custom_remember")
						sealedSessionValue = fmt.Sprintf("%v", raw)
						// Verify Config() returns cloned slices.
						c1 := laravelimpersonate.From[testUser](r).Config()
						c1.AdditionalGuards[0].Name = "mutated"
						c2 := laravelimpersonate.From[testUser](r).Config()
						configCloneSafe = c2.AdditionalGuards[0].Name == "admin"
						return web.Text(fmt.Sprintf("web=%s", auth.ID(r)))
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
		if _, ok := b.cookies["remember_web"]; !ok {
			t.Fatal("expected remember_web cookie")
		}

		tok = b.csrfToken(t)
		if r := b.do(http.MethodPost, "/impersonate/take/adm-2/admin", url.Values{"_token": {tok}}, nil); r.Code != http.StatusFound {
			t.Fatalf("web->admin take = %d: %s", r.Code, r.Body.String())
		}
		// Even with custom RememberPrefix, built-in remember_web must be forgotten!
		if _, stillHas := b.cookies["remember_web"]; stillHas {
			t.Fatal("expected remember_web forgotten even when RememberPrefix is customized")
		}
		if webUserInTakeListener != "nil" {
			t.Fatalf("auth.User in TakeImpersonation listener after web->admin switch = %q, want nil", webUserInTakeListener)
		}
		b.do(http.MethodGet, "/inspect", nil, nil)
		if strings.Contains(sealedSessionValue, "admin-remember-token") || strings.Contains(sealedSessionValue, "fingerprint") {
			t.Fatalf("remember cookie was stored unsealed in session: %s", sealedSessionValue)
		}
		if !configCloneSafe {
			t.Fatal("Service.Config() did not clone AdditionalGuards slice")
		}
	})

	t.Run("listener error during HTTP Take still commits redirect and flushes cookies", func(t *testing.T) {
		users := newTestUserStore()
		app, err := laravel.New(laravel.Options{
			Env: config.NewEnv(map[string]string{
				"APP_ENV":        "testing",
				"APP_KEY":        testAppKey(),
				"APP_URL":        "https://app.example.test",
				"SESSION_DRIVER": "memory",
			}),
			Users:    []laravel.UserProvider{laravel.Users[testUser](users)},
			Packages: []laravel.Package{laravelimpersonate.New[testUser](func(cfg *laravelimpersonate.Config[testUser]) { cfg.Users = users; cfg.RegisterRoutes = true })},
			Middleware: func(m *laravel.Middleware, _ *config.Config) {
				m.Web.Append(auth.Session[testUser]{})
			},
			Listeners: []laravel.Listener{
				laravel.Listen(func(context.Context, laravelimpersonate.TakeImpersonation) error {
					return errors.New("audit log unavailable")
				}),
			},
			Routes: laravel.Routes{
				Web: func(route *routing.Router, _ *config.Config) {
					route.Get("/csrf", func(r *web.Request) *web.Response { return web.Text(r.Session().Token()) })
					route.Post("/test-login/{id}", func(r *web.Request) *web.Response {
						u, _ := users.Find(r.Context(), r.PathValue("id"))
						_ = auth.Login(r, u, true)
						return web.Text("ok")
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
		r := b.do(http.MethodPost, "/impersonate/take/2", url.Values{"_token": {tok}}, nil)
		if r.Code != http.StatusFound {
			t.Fatalf("committed take with listener error = %d, want 302", r.Code)
		}
		if _, stillHas := b.cookies["remember_web"]; stillHas {
			t.Fatal("remember_web cookie must still be flushed when listener fails")
		}
	})
}

func TestWebGuardQuietLoginAndLogout(t *testing.T) {
	t.Parallel()

	users := newTestUserStore()
	adminUsers := map[string]testUser{
		"adm-2": {ID: "adm-2", Name: "CustomTarget", Password: "hash-ct-2", Admin: false, Impersonable: true},
	}

	var beforeFP, sameGuardFP, afterLogoutFP, restoredFP string
	var sameGuardUID, afterLogoutUID, restoredUID string
	var afterLogoutUserIsNil bool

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
						Name: "admin",
						Build: func(r *web.Request) impersonate.Guard {
							return &sessionCustomGuard{name: "admin", session: r.Session(), users: adminUsers}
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
				route.Post("/test-login/{id}", func(r *web.Request) *web.Response {
					u, _ := users.Find(r.Context(), r.PathValue("id"))
					if err := auth.Login(r, u, false); err != nil {
						return web.Fail(err)
					}
					beforeFP, _ = r.Session().Get("_auth.web.fingerprint").(string)
					return web.Text("ok")
				})
				route.Get("/snap", func(r *web.Request) *web.Response {
					uid, _ := r.Session().Get(session.UserIDKey).(string)
					fp, _ := r.Session().Get("_auth.web.fingerprint").(string)
					return web.Text(uid + "|" + fp)
				})
				route.Post("/take-custom", func(r *web.Request) *web.Response {
					if err := laravelimpersonate.TakeByID[testUser](r, "adm-2", "admin"); err != nil {
						return web.Fail(err)
					}
					afterLogoutUserIsNil = auth.User[testUser](r) == nil
					afterLogoutUID, _ = r.Session().Get(session.UserIDKey).(string)
					afterLogoutFP, _ = r.Session().Get("_auth.web.fingerprint").(string)
					return web.Text("ok")
				})
			},
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}

	b := newBrowser(app)
	tok := b.csrfToken(t)
	if r := b.do(http.MethodPost, "/test-login/1", url.Values{"_token": {tok}}, nil); r.Code != http.StatusOK {
		t.Fatalf("login = %d", r.Code)
	}
	if beforeFP == "" {
		t.Fatal("expected _auth.web.fingerprint set on initial login")
	}

	// Same-guard Take exercises webGuard.QuietLogin: swaps UserIDKey and fingerprint without mutating remember_token.
	tok = b.csrfToken(t)
	if r := b.do(http.MethodPost, "/impersonate/take/2", url.Values{"_token": {tok}}, nil); r.Code != http.StatusFound {
		t.Fatalf("same-guard take = %d", r.Code)
	}
	snap := strings.SplitN(b.do(http.MethodGet, "/snap", nil, nil).Body.String(), "|", 2)
	sameGuardUID, sameGuardFP = snap[0], snap[1]
	if sameGuardUID != "2" || sameGuardFP == "" || sameGuardFP == beforeFP {
		t.Fatalf("after QuietLogin: uid=%q fp=%q (beforeFP=%q)", sameGuardUID, sameGuardFP, beforeFP)
	}

	// Leave restores user 1 on web guard.
	tok = b.csrfToken(t)
	if r := b.do(http.MethodPost, "/impersonate/leave", url.Values{"_token": {tok}}, nil); r.Code != http.StatusFound {
		t.Fatalf("same-guard leave = %d", r.Code)
	}

	// Cross-guard Take (web -> admin) exercises webGuard.QuietLogout: clears UserIDKey, fingerprint, and request auth.User.
	tok = b.csrfToken(t)
	if r := b.do(http.MethodPost, "/take-custom", url.Values{"_token": {tok}}, nil); r.Code != http.StatusOK {
		t.Fatalf("cross-guard take = %d: %s", r.Code, r.Body.String())
	}
	if !afterLogoutUserIsNil || afterLogoutUID != "" || afterLogoutFP != "" {
		t.Fatalf("after QuietLogout: userNil=%v uid=%q fp=%q", afterLogoutUserIsNil, afterLogoutUID, afterLogoutFP)
	}

	// Leave restores web guard user 1 and its fingerprint.
	tok = b.csrfToken(t)
	if r := b.do(http.MethodPost, "/impersonate/leave", url.Values{"_token": {tok}}, nil); r.Code != http.StatusFound {
		t.Fatalf("cross-guard leave = %d", r.Code)
	}
	snap = strings.SplitN(b.do(http.MethodGet, "/snap", nil, nil).Body.String(), "|", 2)
	restoredUID, restoredFP = snap[0], snap[1]
	if restoredUID != "1" || restoredFP != beforeFP {
		t.Fatalf("after Leave restore: uid=%q fp=%q want 1 / %q", restoredUID, restoredFP, beforeFP)
	}
	if users.rememberWrites != 0 {
		t.Fatalf("remember_token updated %d times during quiet login/logout, want 0", users.rememberWrites)
	}
}

func TestSecurityRecheckRegressionsHTTP(t *testing.T) {
	t.Parallel()

	t.Run("webGuard ignores caller context auth identity and binds to its request", func(t *testing.T) {
		users := newTestUserStore()
		adminUser, _ := users.Find(context.Background(), "1")
		var directTakeErr error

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
			Routes: laravel.Routes{
				Web: func(route *routing.Router, _ *config.Config) {
					route.Get("/csrf", func(r *web.Request) *web.Response { return web.Text(r.Session().Token()) })
					route.Post("/test-login/{id}", func(r *web.Request) *web.Response {
						u, _ := users.Find(r.Context(), r.PathValue("id"))
						_ = auth.Login(r, u, false)
						return web.Text("ok")
					})
					route.Post("/spoof-ctx-take", func(r *web.Request) *web.Response {
						mgr, err := laravelimpersonate.Manager[testUser](r)
						if err != nil {
							return web.Fail(err)
						}
						// Request is authenticated as member (ID 2), but caller passes a
						// fabricated context carrying admin (ID 1) to Manager.Take.
						spoofedCtx := auth.WithUser(context.Background(), adminUser)
						target, _ := users.Find(r.Context(), "2")
						directTakeErr = mgr.Take(spoofedCtx, *adminUser, *target, "web")
						return web.Text("done")
					})
				},
			},
		})
		if err != nil {
			t.Fatalf("laravel.New: %v", err)
		}

		b := newBrowser(app)
		tok := b.csrfToken(t)
		b.do(http.MethodPost, "/test-login/2", url.Values{"_token": {tok}}, nil)
		tok = b.csrfToken(t)
		b.do(http.MethodPost, "/spoof-ctx-take", url.Values{"_token": {tok}}, nil)
		if !errors.Is(directTakeErr, impersonate.ErrUnauthenticated) {
			t.Fatalf("spoofed ctx Take err = %v, want ErrUnauthenticated", directTakeErr)
		}
	})

	t.Run("concurrent POST /logout prevents in-flight POST /impersonate/leave from resurrecting actor", func(t *testing.T) {
		users := newTestUserStore()
		logoutEntered := make(chan struct{})
		releaseLogout := make(chan struct{})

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
				}),
			},
			Middleware: func(m *laravel.Middleware, _ *config.Config) {
				m.Web.Append(auth.Session[testUser]{})
			},
			Routes: laravel.Routes{
				Web: func(route *routing.Router, _ *config.Config) {
					route.Get("/csrf", func(r *web.Request) *web.Response { return web.Text(r.Session().Token()) })
					route.Get("/whoami", func(r *web.Request) *web.Response {
						if auth.ID(r) == "" {
							return web.Text("guest")
						}
						return web.Text("user=" + auth.ID(r))
					})
					route.Post("/test-login/{id}", func(r *web.Request) *web.Response {
						u, _ := users.Find(r.Context(), r.PathValue("id"))
						_ = auth.Login(r, u, false)
						return web.Text("ok")
					})
					route.Post("/logout", func(r *web.Request) *web.Response {
						close(logoutEntered)
						<-releaseLogout
						auth.Logout(r)
						return web.Text("logged-out")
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
		if r := b.do(http.MethodPost, "/impersonate/take/2", url.Values{"_token": {tok}}, nil); r.Code != http.StatusFound {
			t.Fatalf("take = %d", r.Code)
		}
		tok = b.csrfToken(t)

		// Snapshot identical cookies for both concurrent requests.
		cookieHeader := ""
		for _, c := range b.cookies {
			if cookieHeader != "" {
				cookieHeader += "; "
			}
			cookieHeader += c.Name + "=" + c.Value
		}

		makeReq := func(path string) *http.Request {
			body := url.Values{"_token": {tok}}.Encode()
			req := httptest.NewRequest(http.MethodPost, "https://app.example.test"+path, strings.NewReader(body))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Cookie", cookieHeader)
			return req
		}

		logoutRec := httptest.NewRecorder()
		leaveRec := httptest.NewRecorder()
		var wg sync.WaitGroup
		wg.Add(2)

		go func() {
			defer wg.Done()
			app.ServeHTTP(logoutRec, makeReq("/logout"))
		}()

		// Wait until /logout holds the session lock and has entered its handler,
		// then fire concurrent /impersonate/leave with the same session cookie.
		<-logoutEntered
		go func() {
			defer wg.Done()
			app.ServeHTTP(leaveRec, makeReq("/impersonate/leave"))
		}()

		// Release /logout so it finishes auth.Logout + session save.
		close(releaseLogout)
		wg.Wait()

		if logoutRec.Code != http.StatusOK {
			t.Fatalf("logout status = %d", logoutRec.Code)
		}
		if leaveRec.Code != http.StatusForbidden {
			t.Fatalf("concurrent leave after logout = %d, want 403 (must not resurrect actor)", leaveRec.Code)
		}
		// Apply cookies from the leave response (if any) and verify the browser is guest.
		for _, c := range leaveRec.Result().Cookies() {
			if c.MaxAge < 0 {
				delete(b.cookies, c.Name)
			} else {
				b.cookies[c.Name] = c
			}
		}
		if who := b.do(http.MethodGet, "/whoami", nil, nil).Body.String(); who != "guest" {
			t.Fatalf("whoami after concurrent logout+leave = %q, want guest", who)
		}
	})

	t.Run("Service.CoreConfig and State.CoreConfig clone AdditionalRememberPrefixes and quarantined session stays protected", func(t *testing.T) {
		users := newTestUserStore()
		var serviceCloneSafe, stateCloneSafe bool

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
					cfg.RememberPrefix = "custom_remember"
				}),
			},
			Middleware: func(m *laravel.Middleware, _ *config.Config) {
				m.Web.Append(auth.Session[testUser]{})
			},
			Routes: laravel.Routes{
				Web: func(route *routing.Router, _ *config.Config) {
					route.Get("/csrf", func(r *web.Request) *web.Response { return web.Text(r.Session().Token()) })
					route.Get("/check-clone", func(r *web.Request) *web.Response {
						c1 := laravelimpersonate.From[testUser](r).CoreConfig()
						c1.AdditionalRememberPrefixes[0] = "mutated"
						c2 := laravelimpersonate.From[testUser](r).CoreConfig()
						serviceCloneSafe = c2.AdditionalRememberPrefixes[0] == impersonate.DefaultRememberPrefix

						s1 := laravelimpersonate.StateFrom(r).CoreConfig()
						s1.AdditionalRememberPrefixes[0] = "mutated"
						s2 := laravelimpersonate.StateFrom(r).CoreConfig()
						stateCloneSafe = s2.AdditionalRememberPrefixes[0] == impersonate.DefaultRememberPrefix
						return web.Text("ok")
					})
					route.Post("/quarantine", func(r *web.Request) *web.Response {
						r.Session().Put("_impersonate_quarantined", true)
						return web.Text("ok")
					})
					route.Middleware(laravelimpersonate.ProtectFromImpersonation{Abort: true}).
						Get("/protected", func(*web.Request) *web.Response {
							return web.Text("secret")
						})
				},
			},
		})
		if err != nil {
			t.Fatalf("laravel.New: %v", err)
		}

		b := newBrowser(app)
		if r := b.do(http.MethodGet, "/check-clone", nil, nil); r.Code != http.StatusOK {
			t.Fatalf("check-clone = %d", r.Code)
		}
		if !serviceCloneSafe || !stateCloneSafe {
			t.Fatalf("CoreConfig slice clone failed: service=%v state=%v", serviceCloneSafe, stateCloneSafe)
		}
		tok := b.csrfToken(t)
		b.do(http.MethodPost, "/quarantine", url.Values{"_token": {tok}}, nil)
		if r := b.do(http.MethodGet, "/protected", nil, nil); r.Code != http.StatusForbidden {
			t.Fatalf("quarantined session on protected route = %d, want 403", r.Code)
		}
	})
}

// Compile-time check that fstest.MapFS satisfies fs.FS.
var _ fs.FS = fstest.MapFS{}
var _ *session.Session = nil

func TestApplicationAuthTransitions(t *testing.T) {
	for path, want := range map[string]string{"/test-login/2": "user=2 impersonating=false by=", "/test-login/1": "user=1 impersonating=false by=", "/logout": "guest", "/logout-device": "guest", "/rotate": "guest"} {
		t.Run(path, func(t *testing.T) {
			app, _, _ := newTestApp(t, newTestUserStore(), nil)
			b := newBrowser(app)
			post := func(path string) *httptest.ResponseRecorder {
				return b.do(http.MethodPost, path, url.Values{"_token": {b.csrfToken(t)}}, nil)
			}
			if post("/test-login/1").Code != 200 || post("/impersonate/take/2").Code != 302 {
				t.Fatal("setup failed")
			}
			res := post(path)
			if res.Code != 200 || (path == "/rotate" && res.Body.String() != "false") {
				t.Fatalf("transition: %d %s", res.Code, res.Body.String())
			}
			if got := b.do(http.MethodGet, "/whoami", nil, nil).Body.String(); got != want {
				t.Fatalf("got %q, want %q", got, want)
			}
			post("/impersonate/leave")
			if got := b.do(http.MethodGet, "/whoami", nil, nil).Body.String(); got != want {
				t.Fatal("unexpected restoration")
			}
		})
	}
}
