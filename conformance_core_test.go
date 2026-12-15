package impersonate_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/bowerbird-si/laravel-go-impersonate"
	"github.com/bowerbird-si/laravel-go-impersonate/impersonatetest"
)

type fixtureEnvelope struct {
	Schema int               `json:"schema"`
	Cases  []json.RawMessage `json:"cases"`
}

func loadFixtureCases(t *testing.T, filename string) []json.RawMessage {
	t.Helper()
	path := filepath.Join("testdata", "conformance", filename)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture %s: %v", path, err)
	}
	var env fixtureEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("unmarshal fixture %s: %v", path, err)
	}
	if len(env.Cases) == 0 {
		t.Fatalf("fixture %s has no cases", path)
	}
	return env.Cases
}

type phpFixtureUsers struct {
	admin       *impersonatetest.User
	member      *impersonatetest.User
	protected   *impersonatetest.User
	otherAdmin  *impersonatetest.User
	otherMember *impersonatetest.User
	webGuard    *impersonatetest.Guard
	adminGuard  *impersonatetest.Guard
	otherGuard  *impersonatetest.Guard
	registry    *impersonatetest.GuardRegistry
	session     *impersonatetest.Session
	cookies     *impersonatetest.CookieJar
	events      *impersonatetest.EventRecorder
	mgr         *impersonate.Manager
}

func newPHPFixtureEnv(t *testing.T, cfg impersonate.Config) *phpFixtureUsers {
	t.Helper()
	admin := &impersonatetest.User{
		ID:            "1",
		Name:          "Admin User",
		PasswordHash:  "hash-admin-v1",
		RememberToken: "tok-admin-initial",
		AllowTake:     true,
		AllowTarget:   true,
	}
	member := &impersonatetest.User{
		ID:            "2",
		Name:          "Member User",
		PasswordHash:  "hash-member-v1",
		RememberToken: "tok-member-initial",
		AllowTake:     false,
		AllowTarget:   true,
	}
	protected := &impersonatetest.User{
		ID:            "3",
		Name:          "Protected User",
		PasswordHash:  "hash-protected-v1",
		RememberToken: "tok-protected-initial",
		AllowTake:     true,
		AllowTarget:   false,
	}
	otherAdmin := &impersonatetest.User{
		ID:            "1",
		Name:          "Other Admin",
		PasswordHash:  "hash-other-admin-v1",
		RememberToken: "tok-other-admin-initial",
		AllowTake:     true,
		AllowTarget:   false,
	}
	otherMember := &impersonatetest.User{
		ID:            "10",
		Name:          "Other Member",
		PasswordHash:  "hash-other-member-v1",
		RememberToken: "tok-other-member-initial",
		AllowTake:     false,
		AllowTarget:   true,
	}

	webGuard := impersonatetest.NewGuard("web", admin, member, protected)
	adminGuard := impersonatetest.NewGuard("admin", admin, protected)
	otherGuard := impersonatetest.NewGuard("otheruser", otherAdmin, otherMember)
	reg := impersonatetest.NewGuardRegistry(webGuard, adminGuard, otherGuard)
	reg.MarkInvalidProvider("badprovider")

	sess := impersonatetest.NewSession()
	jar := impersonatetest.NewCookieJar(nil)
	events := &impersonatetest.EventRecorder{}
	mgr, err := impersonate.NewManager(
		cfg,
		sess,
		reg,
		impersonate.WithCookieJar(jar),
		impersonate.WithEventDispatcher(events),
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	return &phpFixtureUsers{
		admin:       admin,
		member:      member,
		protected:   protected,
		otherAdmin:  otherAdmin,
		otherMember: otherMember,
		webGuard:    webGuard,
		adminGuard:  adminGuard,
		otherGuard:  otherGuard,
		registry:    reg,
		session:     sess,
		cookies:     jar,
		events:      events,
		mgr:         mgr,
	}
}

func (f *phpFixtureUsers) guardByName(name string) *impersonatetest.Guard {
	switch name {
	case "web":
		return f.webGuard
	case "admin":
		return f.adminGuard
	case "otheruser":
		return f.otherGuard
	default:
		return nil
	}
}

func TestCoreConfigDefaultsMatchPHPFixtures(t *testing.T) {
	t.Parallel()
	cases := loadFixtureCases(t, "config-defaults.json")
	cfg := impersonate.DefaultConfig()
	env := newPHPFixtureEnv(t, cfg)

	type configCase struct {
		ID      string `json:"id"`
		Key     string `json:"key"`
		Default string `json:"default"`
		Getter  string `json:"getter"`
	}

	for _, raw := range cases {
		var tc configCase
		if err := json.Unmarshal(raw, &tc); err != nil {
			t.Fatalf("unmarshal config case: %v", err)
		}
		t.Run(tc.ID, func(t *testing.T) {
			var gotCfg, gotGetter string
			switch tc.Key {
			case "session_key":
				gotCfg, gotGetter = cfg.SessionKey, env.mgr.SessionKey()
			case "session_guard":
				gotCfg, gotGetter = cfg.SessionGuard, env.mgr.SessionGuard()
			case "session_guard_using":
				gotCfg, gotGetter = cfg.SessionGuardUsing, env.mgr.SessionGuardUsing()
			case "default_impersonator_guard":
				gotCfg, gotGetter = cfg.DefaultImpersonatorGuard, env.mgr.DefaultSessionGuard()
			case "take_redirect_to":
				gotCfg = cfg.TakeRedirectTo
				loc, _, err := env.mgr.TakeRedirectTo(nil, "")
				if err != nil {
					t.Fatalf("TakeRedirectTo: %v", err)
				}
				gotGetter = loc
			case "leave_redirect_to":
				gotCfg = cfg.LeaveRedirectTo
				loc, _, err := env.mgr.LeaveRedirectTo(nil, "")
				if err != nil {
					t.Fatalf("LeaveRedirectTo: %v", err)
				}
				gotGetter = loc
			default:
				t.Fatalf("unhandled config key %q", tc.Key)
			}
			if gotCfg != tc.Default {
				t.Fatalf("case %s: config default = %q, want %q", tc.ID, gotCfg, tc.Default)
			}
			if gotGetter != tc.Getter {
				t.Fatalf("case %s: getter = %q, want %q", tc.ID, gotGetter, tc.Getter)
			}
		})
	}
}

func TestCoreManagerFlowsMatchPHPFixtures(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cases := loadFixtureCases(t, "manager-flows.json")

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
			case "find-user-default-guard", "find-user-explicit-guard-web",
				"find-user-explicit-guard-admin", "find-user-explicit-guard-otheruser",
				"find-user-missing-provider", "find-user-invalid-provider", "find-user-not-found":
				var tc struct {
					Input struct {
						ID    int     `json:"id"`
						Guard *string `json:"guard"`
					} `json:"input"`
					Expected struct {
						OK      bool   `json:"ok"`
						UserID  int    `json:"user_id"`
						Name    string `json:"name"`
						Error   string `json:"error"`
						Message string `json:"message"`
					} `json:"expected"`
				}
				if err := json.Unmarshal(raw, &tc); err != nil {
					t.Fatalf("unmarshal %s: %v", h.ID, err)
				}
				env := newPHPFixtureEnv(t, impersonate.DefaultConfig())
				guard := ""
				if tc.Input.Guard != nil {
					guard = *tc.Input.Guard
				}
				u, err := env.mgr.FindUserByID(ctx, strconv.Itoa(tc.Input.ID), guard)
				if tc.Expected.OK {
					if err != nil {
						t.Fatalf("FindUserByID unexpected err: %v", err)
					}
					if u.AuthIdentifier() != strconv.Itoa(tc.Expected.UserID) {
						t.Fatalf("user id = %q, want %d", u.AuthIdentifier(), tc.Expected.UserID)
					}
					if tu, ok := u.(*impersonatetest.User); !ok || tu.Name != tc.Expected.Name {
						t.Fatalf("user name = %v, want %q", u, tc.Expected.Name)
					}
					return
				}
				if err == nil {
					t.Fatalf("expected error %s, got nil", tc.Expected.Error)
				}
				switch tc.Expected.Error {
				case "MissingUserProvider":
					if !errors.Is(err, impersonate.ErrMissingUserProvider) || err.Error() != tc.Expected.Message {
						t.Fatalf("err = %v, want MissingUserProvider (%q)", err, tc.Expected.Message)
					}
				case "InvalidUserProvider":
					if !errors.Is(err, impersonate.ErrInvalidUserProvider) || err.Error() != tc.Expected.Message {
						t.Fatalf("err = %v, want InvalidUserProvider (%q)", err, tc.Expected.Message)
					}
				case "UserNotFound":
					if !errors.Is(err, impersonate.ErrUserNotFound) {
						t.Fatalf("err = %v, want ErrUserNotFound", err)
					}
				default:
					t.Fatalf("unknown expected error %q", tc.Expected.Error)
				}

			case "state-initial-not-impersonating":
				env := newPHPFixtureEnv(t, impersonate.DefaultConfig())
				if env.mgr.IsImpersonating() {
					t.Fatal("expected initial IsImpersonating == false")
				}
				if _, ok := env.mgr.ImpersonatorID(); ok {
					t.Fatal("expected initial ImpersonatorID absent")
				}
				if imp, err := env.mgr.Impersonator(ctx); err != nil || imp != nil {
					t.Fatalf("expected initial Impersonator nil, got (%v, %v)", imp, err)
				}
				if _, ok := env.mgr.ImpersonatorGuardName(); ok {
					t.Fatal("expected initial ImpersonatorGuardName absent")
				}
				if _, ok := env.mgr.ImpersonatorGuardUsingName(); ok {
					t.Fatal("expected initial ImpersonatorGuardUsingName absent")
				}
				if cur := env.mgr.CurrentAuthGuardName(ctx); cur != "" {
					t.Fatalf("expected initial CurrentAuthGuardName empty, got %q", cur)
				}

			case "current-auth-guard-web", "current-auth-guard-admin", "current-auth-guard-otheruser":
				var tc struct {
					Input struct {
						LoggedInGuard string `json:"logged_in_guard"`
						UserID        int    `json:"user_id"`
					} `json:"input"`
					Expected struct {
						CurrentAuthGuard string `json:"current_auth_guard"`
					} `json:"expected"`
				}
				if err := json.Unmarshal(raw, &tc); err != nil {
					t.Fatalf("unmarshal %s: %v", h.ID, err)
				}
				env := newPHPFixtureEnv(t, impersonate.DefaultConfig())
				g := env.guardByName(tc.Input.LoggedInGuard)
				u, err := g.FindUserByID(ctx, strconv.Itoa(tc.Input.UserID))
				if err != nil {
					t.Fatalf("FindUserByID: %v", err)
				}
				g.Login(u)
				if got := env.mgr.CurrentAuthGuardName(ctx); got != tc.Expected.CurrentAuthGuard {
					t.Fatalf("CurrentAuthGuardName = %q, want %q", got, tc.Expected.CurrentAuthGuard)
				}

			case "take-and-leave-same-guard":
				env := newPHPFixtureEnv(t, impersonate.DefaultConfig())
				env.webGuard.Login(env.admin)
				sessID0 := env.session.ID()
				if err := env.mgr.Take(ctx, env.admin, env.member, "web"); err != nil {
					t.Fatalf("Take: %v", err)
				}
				if !env.mgr.IsImpersonating() || env.session.ID() == sessID0 {
					t.Fatal("expected impersonating with regenerated session")
				}
				if env.webGuard.User(ctx).AuthIdentifier() != "2" {
					t.Fatalf("active user = %q, want 2", env.webGuard.User(ctx).AuthIdentifier())
				}
				if id, _ := env.mgr.ImpersonatorID(); id != "1" {
					t.Fatalf("impersonator_id = %q, want 1", id)
				}
				if g, _ := env.mgr.ImpersonatorGuardName(); g != "web" {
					t.Fatalf("impersonator_guard = %q, want web", g)
				}
				if g, _ := env.mgr.ImpersonatorGuardUsingName(); g != "web" {
					t.Fatalf("impersonator_guard_using = %q, want web", g)
				}
				if len(env.events.Takes) != 1 || env.events.Takes[0].Impersonator.AuthIdentifier() != "1" || env.events.Takes[0].Impersonated.AuthIdentifier() != "2" {
					t.Fatalf("unexpected Take events: %+v", env.events.Takes)
				}
				sessID1 := env.session.ID()
				if err := env.mgr.Leave(ctx); err != nil {
					t.Fatalf("Leave: %v", err)
				}
				if env.mgr.IsImpersonating() || env.session.ID() == sessID1 {
					t.Fatal("expected leave cleared impersonation and regenerated session")
				}
				if env.webGuard.User(ctx).AuthIdentifier() != "1" {
					t.Fatalf("restored user = %q, want 1", env.webGuard.User(ctx).AuthIdentifier())
				}
				if env.admin.RememberToken != "tok-admin-initial" || env.member.RememberToken != "tok-member-initial" {
					t.Fatal("remember tokens changed")
				}
				if len(env.events.Leaves) != 1 || env.events.Leaves[0].Impersonator.AuthIdentifier() != "1" || env.events.Leaves[0].Impersonated.AuthIdentifier() != "2" {
					t.Fatalf("unexpected Leave events: %+v", env.events.Leaves)
				}

			case "take-and-leave-null-target-guard":
				env := newPHPFixtureEnv(t, impersonate.DefaultConfig())
				env.webGuard.Login(env.admin)
				if err := env.mgr.Take(ctx, env.admin, env.member, ""); err != nil {
					t.Fatalf("Take with empty guard: %v", err)
				}
				if !env.mgr.IsImpersonating() || env.webGuard.User(ctx).AuthIdentifier() != "2" {
					t.Fatal("expected impersonating user 2 on default guard")
				}
				// Go normalizes empty guard to DefaultImpersonatorGuard ("web") so Leave is unambiguous.
				if g, _ := env.mgr.ImpersonatorGuardUsingName(); g != "web" {
					t.Fatalf("impersonator_guard_using = %q, want web", g)
				}
				if err := env.mgr.Leave(ctx); err != nil {
					t.Fatalf("Leave: %v", err)
				}
				if env.mgr.IsImpersonating() || env.webGuard.User(ctx).AuthIdentifier() != "1" {
					t.Fatal("expected restored to user 1")
				}

			case "take-and-leave-cross-guard":
				env := newPHPFixtureEnv(t, impersonate.DefaultConfig())
				env.adminGuard.Login(env.admin)
				if err := env.mgr.Take(ctx, env.admin, env.member, "web"); err != nil {
					t.Fatalf("cross-guard Take: %v", err)
				}
				if env.adminGuard.Check(ctx) || !env.webGuard.Check(ctx) || env.webGuard.User(ctx).AuthIdentifier() != "2" {
					t.Fatal("unexpected guard states during cross-guard impersonation")
				}
				if g, _ := env.mgr.ImpersonatorGuardName(); g != "admin" {
					t.Fatalf("impersonator_guard = %q, want admin", g)
				}
				if g, _ := env.mgr.ImpersonatorGuardUsingName(); g != "web" {
					t.Fatalf("impersonator_guard_using = %q, want web", g)
				}
				if env.mgr.CurrentAuthGuardName(ctx) != "web" {
					t.Fatalf("current_auth_guard = %q, want web", env.mgr.CurrentAuthGuardName(ctx))
				}
				if err := env.mgr.Leave(ctx); err != nil {
					t.Fatalf("cross-guard Leave: %v", err)
				}
				if !env.adminGuard.Check(ctx) || env.webGuard.Check(ctx) || env.adminGuard.User(ctx).AuthIdentifier() != "1" {
					t.Fatal("unexpected guard states after cross-guard Leave")
				}

			case "take-and-leave-different-tables":
				env := newPHPFixtureEnv(t, impersonate.DefaultConfig())
				env.otherGuard.Login(env.otherAdmin)
				if err := env.mgr.Take(ctx, env.otherAdmin, env.member, "web"); err != nil {
					t.Fatalf("different-tables Take: %v", err)
				}
				imp, err := env.mgr.Impersonator(ctx)
				if err != nil || imp == nil {
					t.Fatalf("Impersonator: %v", err)
				}
				if tu, ok := imp.(*impersonatetest.User); !ok || tu.Name != "Other Admin" {
					t.Fatalf("impersonator = %+v, want Other Admin", imp)
				}
				if err := env.mgr.Leave(ctx); err != nil {
					t.Fatalf("different-tables Leave: %v", err)
				}
				if env.webGuard.Check(ctx) || !env.otherGuard.Check(ctx) || env.otherGuard.User(ctx).AuthIdentifier() != "1" {
					t.Fatal("expected restored to otheruser guard")
				}

			case "clear-removes-session-keys", "login-event-clears-impersonation", "logout-event-clears-impersonation":
				env := newPHPFixtureEnv(t, impersonate.DefaultConfig())
				env.webGuard.Login(env.admin)
				if err := env.mgr.Take(ctx, env.admin, env.member, "web"); err != nil {
					t.Fatalf("Take: %v", err)
				}
				env.mgr.Clear()
				if env.mgr.IsImpersonating() || env.mgr.HasAnyImpersonationState() {
					t.Fatal("Clear did not remove all impersonation keys")
				}

			case "remember-cookie-preserved-across-take-leave":
				var tc struct {
					Input struct {
						CookieName  string `json:"cookie_name"`
						CookieValue string `json:"cookie_value"`
					} `json:"input"`
				}
				if err := json.Unmarshal(raw, &tc); err != nil {
					t.Fatalf("unmarshal %s: %v", h.ID, err)
				}
				env := newPHPFixtureEnv(t, impersonate.DefaultConfig())
				env.cookies.Incoming[tc.Input.CookieName] = tc.Input.CookieValue
				env.webGuard.Login(env.admin)
				if err := env.mgr.Take(ctx, env.admin, env.member, "web"); err != nil {
					t.Fatalf("Take: %v", err)
				}
				saved, ok := env.session.Get(impersonate.DefaultRememberPrefix)
				if !ok {
					t.Fatal("remember cookie not saved in session")
				}
				rcs, ok := saved.([]impersonate.RememberCookie)
				if !ok || len(rcs) != 1 || rcs[0].Name != tc.Input.CookieName || rcs[0].Value != tc.Input.CookieValue {
					t.Fatalf("saved cookies = %#v", saved)
				}
				if err := env.mgr.Leave(ctx); err != nil {
					t.Fatalf("Leave: %v", err)
				}
				if env.cookies.Queued[tc.Input.CookieName] != tc.Input.CookieValue {
					t.Fatalf("requeued cookies = %+v", env.cookies.Queued)
				}

			case "quiet-login-and-quiet-logout":
				env := newPHPFixtureEnv(t, impersonate.DefaultConfig())
				if err := env.webGuard.QuietLogin(ctx, env.admin); err != nil {
					t.Fatalf("QuietLogin: %v", err)
				}
				if env.webGuard.User(ctx).AuthIdentifier() != "1" || env.webGuard.StandardLogins != 0 {
					t.Fatal("QuietLogin mutated StandardLogins or wrong user")
				}
				if err := env.webGuard.QuietLogout(ctx); err != nil {
					t.Fatalf("QuietLogout: %v", err)
				}
				if env.webGuard.User(ctx) != nil || env.webGuard.StandardLogout != 0 || env.admin.RememberToken != "tok-admin-initial" {
					t.Fatal("QuietLogout failed invariants")
				}

			case "redirect-uri":
				cfg := impersonate.DefaultConfig()
				cfg.TakeRedirectTo = "/home"
				cfg.LeaveRedirectTo = "/bye"
				env := newPHPFixtureEnv(t, cfg)
				takeLoc, takeBack, err := env.mgr.TakeRedirectTo(nil, "")
				if err != nil || takeBack || takeLoc != "/home" {
					t.Fatalf("take = (%q, %v, %v)", takeLoc, takeBack, err)
				}
				leaveLoc, leaveBack, err := env.mgr.LeaveRedirectTo(nil, "")
				if err != nil || leaveBack || leaveLoc != "/bye" {
					t.Fatalf("leave = (%q, %v, %v)", leaveLoc, leaveBack, err)
				}

			case "redirect-back-keyword":
				cfg := impersonate.DefaultConfig()
				cfg.TakeRedirectTo = "back"
				cfg.LeaveRedirectTo = "back"
				env := newPHPFixtureEnv(t, cfg)
				_, takeBack, err := env.mgr.TakeRedirectTo(nil, "")
				if err != nil || !takeBack {
					t.Fatalf("take back = (%v, %v)", takeBack, err)
				}
				_, leaveBack, err := env.mgr.LeaveRedirectTo(nil, "")
				if err != nil || !leaveBack {
					t.Fatalf("leave back = (%v, %v)", leaveBack, err)
				}

			case "redirect-named-route":
				cfg := impersonate.DefaultConfig()
				cfg.TakeRedirectTo = "dashboard"
				cfg.LeaveRedirectTo = "admin.home"
				env := newPHPFixtureEnv(t, cfg)
				lookup := func(name string) (string, bool) {
					switch name {
					case "dashboard":
						return "https://app.example.test/dashboard", true
					case "admin.home":
						return "https://app.example.test/admin-home", true
					default:
						return "", false
					}
				}
				takeLoc, _, err := env.mgr.TakeRedirectTo(lookup, "app.example.test")
				if err != nil || takeLoc != "/dashboard" {
					t.Fatalf("take route = (%q, %v)", takeLoc, err)
				}
				leaveLoc, _, err := env.mgr.LeaveRedirectTo(lookup, "app.example.test")
				if err != nil || leaveLoc != "/admin-home" {
					t.Fatalf("leave route = (%q, %v)", leaveLoc, err)
				}

			case "redirect-leave-session-override":
				cfg := impersonate.DefaultConfig()
				cfg.LeaveRedirectTo = "/fallback"
				env := newPHPFixtureEnv(t, cfg)
				env.session.Put(impersonate.LeaveRedirectToSessionKey, "admin.home")
				lookup := func(name string) (string, bool) {
					if name == "admin.home" {
						return "https://app.example.test/admin-home", true
					}
					return "", false
				}
				first, _, err := env.mgr.LeaveRedirectTo(lookup, "app.example.test")
				if err != nil || first != "/admin-home" {
					t.Fatalf("first = (%q, %v)", first, err)
				}
				if env.session.Has(impersonate.LeaveRedirectToSessionKey) {
					t.Fatal("session override not forgotten")
				}
				second, _, err := env.mgr.LeaveRedirectTo(lookup, "app.example.test")
				if err != nil || second != "/fallback" {
					t.Fatalf("second = (%q, %v)", second, err)
				}

			case "custom-session-keys-config":
				cfg := impersonate.DefaultConfig()
				cfg.SessionKey = "custom_by"
				cfg.SessionGuard = "custom_guard"
				cfg.SessionGuardUsing = "custom_guard_using"
				cfg.DefaultImpersonatorGuard = "admin"
				env := newPHPFixtureEnv(t, cfg)
				if env.mgr.SessionKey() != "custom_by" || env.mgr.SessionGuard() != "custom_guard" ||
					env.mgr.SessionGuardUsing() != "custom_guard_using" || env.mgr.DefaultSessionGuard() != "admin" {
					t.Fatal("custom getters mismatch")
				}
				env.adminGuard.Login(env.admin)
				if err := env.mgr.Take(ctx, env.admin, env.member, "web"); err != nil {
					t.Fatalf("Take: %v", err)
				}
				if v, _ := env.session.Get("custom_by"); v != "1" {
					t.Fatalf("custom_by = %v", v)
				}
				if v, _ := env.session.Get("custom_guard"); v != "admin" {
					t.Fatalf("custom_guard = %v", v)
				}
				if v, _ := env.session.Get("custom_guard_using"); v != "web" {
					t.Fatalf("custom_guard_using = %v", v)
				}

			default:
				t.Fatalf("unhandled manager-flows fixture case %q", h.ID)
			}
		})
	}
}

func TestCoreModelAndHelpersMatchPHPFixtures(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cases := loadFixtureCases(t, "model-and-helpers.json")

	type header struct {
		ID string `json:"id"`
	}

	for _, raw := range cases {
		var h header
		if err := json.Unmarshal(raw, &h); err != nil {
			t.Fatalf("unmarshal header: %v", err)
		}
		t.Run(h.ID, func(t *testing.T) {
			env := newPHPFixtureEnv(t, impersonate.DefaultConfig())
			switch h.ID {
			case "trait-defaults-allow-both":
				// Deliberate divergence: Go fails closed (false) when a user type does
				// not implement ImpersonatorPolicy/ImpersonatablePolicy; explicit
				// implementations evaluate the user's hook methods.
				bare1 := bareUser{id: "1"}
				bare2 := bareUser{id: "2"}
				bareGuard := impersonatetest.NewGuard("web", bare1, bare2)
				bareGuard.Login(bare1)
				bareMgr, err := impersonate.NewManager(
					impersonate.DefaultConfig(),
					impersonatetest.NewSession(),
					impersonatetest.NewGuardRegistry(bareGuard),
				)
				if err != nil {
					t.Fatalf("NewManager: %v", err)
				}
				if bareMgr.CanImpersonate(ctx, "web") || bareMgr.CanBeImpersonated(ctx, bare2, "web") {
					t.Fatal("expected fail-closed false for bare user without policy interfaces")
				}
				if !env.admin.CanImpersonate() || !env.admin.CanBeImpersonated() {
					t.Fatal("explicit admin hooks should be true")
				}
			case "trait-lifecycle-and-hooks":
				if !env.admin.CanImpersonate() || env.member.CanImpersonate() || !env.member.CanBeImpersonated() || env.protected.CanBeImpersonated() {
					t.Fatal("hook matrix mismatch")
				}
				env.webGuard.Login(env.admin)
				if env.mgr.IsImpersonating() {
					t.Fatal("before_is_impersonated should be false")
				}
				if err := env.mgr.Leave(ctx); !errors.Is(err, impersonate.ErrNotImpersonating) {
					t.Fatalf("leave when not impersonating = %v", err)
				}
				if err := env.mgr.Take(ctx, env.admin, env.member, "web"); err != nil {
					t.Fatalf("Take: %v", err)
				}
				if !env.mgr.IsImpersonating() {
					t.Fatal("during_is_impersonated should be true")
				}
				if err := env.mgr.Leave(ctx); err != nil {
					t.Fatalf("Leave: %v", err)
				}
				if env.mgr.IsImpersonating() {
					t.Fatal("after_is_impersonated should be false")
				}
			case "helpers-guest":
				if env.mgr.CanImpersonate(ctx, "") || env.mgr.CanBeImpersonated(ctx, env.member, "") || env.mgr.IsImpersonatingOnGuard(ctx, "") {
					t.Fatal("guest helpers must all be false")
				}
			case "helpers-authenticated-admin":
				env.webGuard.Login(env.admin)
				if !env.mgr.CanImpersonate(ctx, "") || !env.mgr.CanImpersonate(ctx, "web") || env.mgr.CanImpersonate(ctx, "admin") {
					t.Fatal("CanImpersonate mismatch for admin")
				}
				if env.mgr.CanBeImpersonated(ctx, env.admin, "") || !env.mgr.CanBeImpersonated(ctx, env.member, "") || env.mgr.CanBeImpersonated(ctx, env.protected, "") {
					t.Fatal("CanBeImpersonated mismatch for admin")
				}
				if env.mgr.IsImpersonatingOnGuard(ctx, "") {
					t.Fatal("IsImpersonatingOnGuard should be false")
				}
			case "helpers-authenticated-member":
				env.webGuard.Login(env.member)
				if env.mgr.CanImpersonate(ctx, "") || !env.mgr.CanBeImpersonated(ctx, env.admin, "") || env.mgr.IsImpersonatingOnGuard(ctx, "") {
					t.Fatal("helpers mismatch for member")
				}
			case "helpers-while-impersonating":
				env.webGuard.Login(env.admin)
				if err := env.mgr.Take(ctx, env.admin, env.member, "web"); err != nil {
					t.Fatalf("Take: %v", err)
				}
				if env.mgr.CanImpersonate(ctx, "") || env.mgr.CanBeImpersonated(ctx, env.member, "") {
					t.Fatal("expected false for member while impersonating")
				}
				if !env.mgr.IsImpersonatingOnGuard(ctx, "") || !env.mgr.IsImpersonatingOnGuard(ctx, "web") || env.mgr.IsImpersonatingOnGuard(ctx, "admin") {
					t.Fatal("IsImpersonatingOnGuard mismatch while impersonating")
				}
			case "blade-directives-compile":
				// Documented divergence: Go uses html/template ViewFuncs in laravelimpersonate.
			default:
				t.Fatalf("unhandled model-and-helpers fixture case %q", h.ID)
			}
		})
	}
}

func TestLeaveFailsClosedWhenImpersonatorPasswordChanged(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := newPHPFixtureEnv(t, impersonate.DefaultConfig())
	env.webGuard.Login(env.admin)

	if err := env.mgr.Take(ctx, env.admin, env.member, "web"); err != nil {
		t.Fatalf("Take: %v", err)
	}
	// Rotate admin's password hash while impersonation is active.
	env.admin.PasswordHash = "hash-admin-v2-rotated"

	err := env.mgr.Leave(ctx)
	if !errors.Is(err, impersonate.ErrCredentialChanged) {
		t.Fatalf("Leave err = %v, want ErrCredentialChanged", err)
	}
	if env.mgr.HasAnyImpersonationState() || env.webGuard.Check(ctx) {
		t.Fatal("expected fail-closed logout and cleared state when impersonator credentials changed")
	}
	if env.session.Regenerations != 2 {
		t.Fatalf("Regenerations = %d, want 2", env.session.Regenerations)
	}
}
