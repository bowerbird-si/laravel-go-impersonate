package impersonate_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bowerbird-si/laravel-go-impersonate"
	"github.com/bowerbird-si/laravel-go-impersonate/impersonatetest"
)

type bareUser struct {
	id string
}

func (u bareUser) AuthIdentifier() string { return u.id }

func newTestFixture() (
	ctx context.Context,
	admin, member, superAdmin, otherAdmin *impersonatetest.User,
	webGuard, adminGuard, otherGuard *impersonatetest.Guard,
	registry *impersonatetest.GuardRegistry,
	sess *impersonatetest.Session,
	jar *impersonatetest.CookieJar,
	events *impersonatetest.EventRecorder,
	mgr *impersonate.Manager,
) {
	ctx = context.Background()
	admin = &impersonatetest.User{
		ID:            "admin@example.test",
		Name:          "Admin",
		PasswordHash:  "$2y$10$adminhashvalue000000000000000000000000000000000000000",
		RememberToken: "impersonator_token",
		AllowTake:     true,
		AllowTarget:   true,
	}
	member = &impersonatetest.User{
		ID:            "member@example.test",
		Name:          "Member",
		PasswordHash:  "$2y$10$memberhashvalue00000000000000000000000000000000000000",
		RememberToken: "impersonated_token",
		AllowTake:     false,
		AllowTarget:   true,
	}
	superAdmin = &impersonatetest.User{
		ID:            "superadmin@example.test",
		Name:          "SuperAdmin",
		PasswordHash:  "$2y$10$superhashvalue000000000000000000000000000000000000000",
		RememberToken: "super_token",
		AllowTake:     true,
		AllowTarget:   false,
	}
	otherAdmin = &impersonatetest.User{
		ID:            "otheradmin@example.test",
		Name:          "OtherAdmin",
		PasswordHash:  "$2y$10$otherhashvalue000000000000000000000000000000000000000",
		RememberToken: "other_token",
		AllowTake:     true,
		AllowTarget:   false,
	}

	webGuard = impersonatetest.NewGuard("web", admin, member, superAdmin)
	adminGuard = impersonatetest.NewGuard("admin", admin, superAdmin)
	otherGuard = impersonatetest.NewGuard("otheruser", otherAdmin)
	registry = impersonatetest.NewGuardRegistry(webGuard, adminGuard, otherGuard)
	registry.MarkInvalidProvider("broken")

	sess = impersonatetest.NewSession()
	jar = impersonatetest.NewCookieJar(nil)
	events = &impersonatetest.EventRecorder{}

	var err error
	mgr, err = impersonate.NewManager(
		impersonate.DefaultConfig(),
		sess,
		registry,
		impersonate.WithCookieJar(jar),
		impersonate.WithEventDispatcher(events),
	)
	if err != nil {
		panic(err)
	}
	return
}

func TestVersionSet(t *testing.T) {
	t.Parallel()
	if impersonate.Version == "" {
		t.Fatal("Version must not be empty")
	}
}

func TestConfigDefaultsAndValidation(t *testing.T) {
	t.Parallel()
	cfg := impersonate.DefaultConfig()
	if cfg.SessionKey != "impersonated_by" {
		t.Fatalf("SessionKey = %q", cfg.SessionKey)
	}
	if cfg.SessionGuard != "impersonator_guard" {
		t.Fatalf("SessionGuard = %q", cfg.SessionGuard)
	}
	if cfg.SessionGuardUsing != "impersonator_guard_using" {
		t.Fatalf("SessionGuardUsing = %q", cfg.SessionGuardUsing)
	}
	if cfg.DefaultImpersonatorGuard != "web" {
		t.Fatalf("DefaultImpersonatorGuard = %q", cfg.DefaultImpersonatorGuard)
	}
	if cfg.TakeRedirectTo != "/" || cfg.LeaveRedirectTo != "/" {
		t.Fatalf("redirects = %q, %q", cfg.TakeRedirectTo, cfg.LeaveRedirectTo)
	}
	if cfg.RememberPrefix != "remember_web" {
		t.Fatalf("RememberPrefix = %q", cfg.RememberPrefix)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("DefaultConfig().Validate(): %v", err)
	}

	badConfigs := []struct {
		name   string
		mutate func(*impersonate.Config)
	}{
		{"colliding session keys", func(c *impersonate.Config) { c.SessionGuard = c.SessionKey }},
		{"colliding remember prefix", func(c *impersonate.Config) { c.RememberPrefix = c.SessionKey }},
		{"whitespace session key", func(c *impersonate.Config) { c.SessionKey = "bad key" }},
		{"invalid default guard", func(c *impersonate.Config) { c.DefaultImpersonatorGuard = "../admin" }},
		{"external take redirect", func(c *impersonate.Config) { c.TakeRedirectTo = "https://evil.example/phish" }},
		{"scheme-relative leave redirect", func(c *impersonate.Config) { c.LeaveRedirectTo = "//evil.example/phish" }},
		{"CRLF in redirect", func(c *impersonate.Config) { c.TakeRedirectTo = "/ok\r\nX-Injected: 1" }},
		{"javascript redirect", func(c *impersonate.Config) { c.TakeRedirectTo = "javascript:alert(1)" }},
		{"backslash redirect", func(c *impersonate.Config) { c.LeaveRedirectTo = `/\evil.example` }},
	}

	for _, tc := range badConfigs {
		t.Run(tc.name, func(t *testing.T) {
			c := impersonate.DefaultConfig()
			tc.mutate(&c)
			if err := c.Validate(); !errors.Is(err, impersonate.ErrInvalidConfig) {
				t.Fatalf("expected ErrInvalidConfig, got %v", err)
			}
		})
	}
}

func TestTakeAndLeaveSameGuard(t *testing.T) {
	t.Parallel()
	ctx, admin, member, _, _, webGuard, _, _, _, sess, _, events, mgr := newTestFixture()

	webGuard.Login(admin)
	sess.Put("password_hash_web", admin.PasswordHash)

	if mgr.IsImpersonating() {
		t.Fatal("expected IsImpersonating() == false before Take")
	}

	if err := mgr.Take(ctx, admin, member, "web"); err != nil {
		t.Fatalf("Take failed: %v", err)
	}

	if !mgr.IsImpersonating() {
		t.Fatal("expected IsImpersonating() == true after Take")
	}
	if got := webGuard.User(ctx).AuthIdentifier(); got != member.ID {
		t.Fatalf("active user = %q, want %q", got, member.ID)
	}
	if id, ok := mgr.ImpersonatorID(); !ok || id != admin.ID {
		t.Fatalf("ImpersonatorID = (%q, %v), want %q", id, ok, admin.ID)
	}
	if g, ok := mgr.ImpersonatorGuardName(); !ok || g != "web" {
		t.Fatalf("ImpersonatorGuardName = (%q, %v)", g, ok)
	}
	if g, ok := mgr.ImpersonatorGuardUsingName(); !ok || g != "web" {
		t.Fatalf("ImpersonatorGuardUsingName = (%q, %v)", g, ok)
	}
	imp, err := mgr.Impersonator(ctx)
	if err != nil || imp == nil || imp.AuthIdentifier() != admin.ID {
		t.Fatalf("Impersonator = (%v, %v), want %q", imp, err, admin.ID)
	}
	// Session must be regenerated on Take.
	if sess.Regenerations != 1 {
		t.Fatalf("Regenerations after Take = %d, want 1", sess.Regenerations)
	}
	// Password hash session key must match impersonated user.
	if hash, ok := sess.Get("password_hash_web"); !ok || hash != member.PasswordHash {
		t.Fatalf("password_hash_web after Take = (%v, %v), want %q", hash, ok, member.PasswordHash)
	}
	// Quiet login/logout used; no extra standard Login/Logout events.
	if webGuard.QuietLogouts != 1 || webGuard.QuietLogins != 1 || webGuard.StandardLogins != 1 || webGuard.StandardLogout != 0 {
		t.Fatalf("unexpected guard counts: quiet=(%d,%d) std=(%d,%d)",
			webGuard.QuietLogouts, webGuard.QuietLogins, webGuard.StandardLogins, webGuard.StandardLogout)
	}
	// Remember tokens must remain untouched.
	if admin.RememberToken != "impersonator_token" || member.RememberToken != "impersonated_token" {
		t.Fatal("remember tokens were modified")
	}
	// TakeEvent dispatched.
	if len(events.Takes) != 1 || events.Takes[0].Impersonator.AuthIdentifier() != admin.ID || events.Takes[0].Impersonated.AuthIdentifier() != member.ID {
		t.Fatalf("unexpected Take events: %+v", events.Takes)
	}

	// Leave impersonation.
	if err := mgr.Leave(ctx); err != nil {
		t.Fatalf("Leave failed: %v", err)
	}
	if mgr.IsImpersonating() || mgr.HasAnyImpersonationState() {
		t.Fatal("expected impersonation state cleared after Leave")
	}
	if got := webGuard.User(ctx).AuthIdentifier(); got != admin.ID {
		t.Fatalf("restored user = %q, want %q", got, admin.ID)
	}
	// Session must also be regenerated on Leave.
	if sess.Regenerations != 2 {
		t.Fatalf("Regenerations after Leave = %d, want 2", sess.Regenerations)
	}
	// Password hash restored to admin's hash.
	if hash, ok := sess.Get("password_hash_web"); !ok || hash != admin.PasswordHash {
		t.Fatalf("password_hash_web after Leave = (%v, %v), want %q", hash, ok, admin.PasswordHash)
	}
	// LeaveEvent dispatched.
	if len(events.Leaves) != 1 || events.Leaves[0].Impersonator.AuthIdentifier() != admin.ID || events.Leaves[0].Impersonated.AuthIdentifier() != member.ID {
		t.Fatalf("unexpected Leave events: %+v", events.Leaves)
	}
	// Repeated Leave must fail closed.
	if err := mgr.Leave(ctx); !errors.Is(err, impersonate.ErrNotImpersonating) {
		t.Fatalf("second Leave err = %v, want ErrNotImpersonating", err)
	}
}

func TestCrossGuardTakeAndLeave(t *testing.T) {
	t.Parallel()
	ctx, _, member, _, otherAdmin, webGuard, _, otherGuard, _, sess, _, events, mgr := newTestFixture()

	otherGuard.Login(otherAdmin)
	sess.Put("password_hash_otheruser", otherAdmin.PasswordHash)

	if err := mgr.Take(ctx, otherAdmin, member, "web"); err != nil {
		t.Fatalf("cross-guard Take failed: %v", err)
	}
	if otherGuard.Check(ctx) {
		t.Fatal("expected original guard logged out during impersonation")
	}
	if !webGuard.Check(ctx) || webGuard.User(ctx).AuthIdentifier() != member.ID {
		t.Fatal("expected target guard logged in as member")
	}
	if g, _ := mgr.ImpersonatorGuardName(); g != "otheruser" {
		t.Fatalf("ImpersonatorGuardName = %q, want otheruser", g)
	}
	if g, _ := mgr.ImpersonatorGuardUsingName(); g != "web" {
		t.Fatalf("ImpersonatorGuardUsingName = %q, want web", g)
	}
	if sess.Has("password_hash_otheruser") {
		t.Fatal("expected original guard password hash removed during cross-guard impersonation")
	}
	if hash, _ := sess.Get("password_hash_web"); hash != member.PasswordHash {
		t.Fatalf("password_hash_web = %v, want %q", hash, member.PasswordHash)
	}

	if err := mgr.Leave(ctx); err != nil {
		t.Fatalf("cross-guard Leave failed: %v", err)
	}
	if webGuard.Check(ctx) {
		t.Fatal("expected web guard logged out after Leave")
	}
	if !otherGuard.Check(ctx) || otherGuard.User(ctx).AuthIdentifier() != otherAdmin.ID {
		t.Fatal("expected otheruser guard restored to otherAdmin")
	}
	if sess.Has("password_hash_web") {
		t.Fatal("expected target guard password hash removed after Leave")
	}
	if hash, _ := sess.Get("password_hash_otheruser"); hash != otherAdmin.PasswordHash {
		t.Fatalf("password_hash_otheruser = %v, want %q", hash, otherAdmin.PasswordHash)
	}
	if len(events.Leaves) != 1 || events.Leaves[0].ImpersonatorGuard != "otheruser" || events.Leaves[0].ImpersonatedGuard != "web" {
		t.Fatalf("unexpected LeaveEvent guards: %+v", events.Leaves)
	}
}

func TestSecurityPolicyHooksEnforcedOnEveryTake(t *testing.T) {
	t.Parallel()

	t.Run("denies actor failing CanImpersonate", func(t *testing.T) {
		ctx, admin, member, _, _, webGuard, _, _, _, sess, _, _, mgr := newTestFixture()
		webGuard.Login(member) // member.AllowTake == false
		err := mgr.Take(ctx, member, admin, "web")
		if !errors.Is(err, impersonate.ErrCannotImpersonate) {
			t.Fatalf("err = %v, want ErrCannotImpersonate", err)
		}
		if mgr.IsImpersonating() || sess.Regenerations != 0 {
			t.Fatal("failed Take must not mutate session")
		}
	})

	t.Run("denies target failing CanBeImpersonated", func(t *testing.T) {
		ctx, admin, _, superAdmin, _, webGuard, _, _, _, sess, _, _, mgr := newTestFixture()
		webGuard.Login(admin) // superAdmin.AllowTarget == false
		err := mgr.Take(ctx, admin, superAdmin, "web")
		if !errors.Is(err, impersonate.ErrCannotBeImpersonated) {
			t.Fatalf("err = %v, want ErrCannotBeImpersonated", err)
		}
		if mgr.IsImpersonating() || sess.Regenerations != 0 {
			t.Fatal("failed Take must not mutate session")
		}
	})

	t.Run("fails closed when user implements no policy interface", func(t *testing.T) {
		ctx := context.Background()
		u1 := bareUser{id: "1"}
		u2 := bareUser{id: "2"}
		g := impersonatetest.NewGuard("web", u1, u2)
		g.Login(u1)
		mgr, err := impersonate.NewManager(impersonate.DefaultConfig(), impersonatetest.NewSession(), impersonatetest.NewGuardRegistry(g))
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		if err := mgr.Take(ctx, u1, u2, "web"); !errors.Is(err, impersonate.ErrCannotImpersonate) {
			t.Fatalf("err = %v, want ErrCannotImpersonate (fail closed)", err)
		}
		// Even if actor policy allows, target without policy must still fail closed.
		mgr2, err := impersonate.NewManager(
			impersonate.DefaultConfig(),
			impersonatetest.NewSession(),
			impersonatetest.NewGuardRegistry(g),
			impersonate.WithPolicy(impersonate.Policy{
				CanImpersonate: func(context.Context, impersonate.User) bool { return true },
			}),
		)
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		if err := mgr2.Take(ctx, u1, u2, "web"); !errors.Is(err, impersonate.ErrCannotBeImpersonated) {
			t.Fatalf("err = %v, want ErrCannotBeImpersonated (fail closed)", err)
		}
	})
}

func TestSecuritySelfNestedAndUnauthenticatedTakeRejected(t *testing.T) {
	t.Parallel()

	t.Run("blocks self-impersonation on same guard", func(t *testing.T) {
		ctx, admin, _, _, _, webGuard, _, _, _, _, _, _, mgr := newTestFixture()
		webGuard.Login(admin)
		if err := mgr.Take(ctx, admin, admin, "web"); !errors.Is(err, impersonate.ErrSelfImpersonation) {
			t.Fatalf("err = %v, want ErrSelfImpersonation", err)
		}
	})

	t.Run("blocks nested impersonation", func(t *testing.T) {
		ctx, admin, member, _, _, webGuard, _, _, _, _, _, _, mgr := newTestFixture()
		// Even if member had AllowTake=true, nested impersonation MUST fail.
		member.AllowTake = true
		webGuard.Login(admin)
		if err := mgr.Take(ctx, admin, member, "web"); err != nil {
			t.Fatalf("first Take: %v", err)
		}
		if err := mgr.Take(ctx, member, admin, "web"); !errors.Is(err, impersonate.ErrAlreadyImpersonating) {
			t.Fatalf("nested Take err = %v, want ErrAlreadyImpersonating", err)
		}
		if got := webGuard.User(ctx).AuthIdentifier(); got != member.ID {
			t.Fatalf("active user changed on rejected nested Take: %q", got)
		}
	})

	t.Run("blocks unauthenticated or mismatched actor", func(t *testing.T) {
		ctx, admin, member, _, _, webGuard, _, _, _, _, _, _, mgr := newTestFixture()
		// Guest cannot take.
		if err := mgr.Take(ctx, admin, member, "web"); !errors.Is(err, impersonate.ErrUnauthenticated) {
			t.Fatalf("guest Take err = %v, want ErrUnauthenticated", err)
		}
		// Logged in as member, trying to claim from=admin must fail.
		webGuard.Login(member)
		if err := mgr.Take(ctx, admin, member, "web"); !errors.Is(err, impersonate.ErrUnauthenticated) {
			t.Fatalf("spoofed actor Take err = %v, want ErrUnauthenticated", err)
		}
	})
}

func TestRememberCookieSavedForgottenAndRestored(t *testing.T) {
	t.Parallel()
	ctx, admin, member, _, _, webGuard, _, _, _, sess, jar, _, mgr := newTestFixture()

	jar.Incoming["remember_web_59ba36addc2b2f9401580f014c7f58ea4e30989d"] = "encrypted-admin-cookie"
	jar.Incoming["evil_remember_web"] = "must-be-ignored"
	jar.Incoming["other"] = "value"
	webGuard.Login(admin)

	if err := mgr.Take(ctx, admin, member, "web"); err != nil {
		t.Fatalf("Take: %v", err)
	}

	raw, ok := sess.Get(impersonate.DefaultRememberPrefix)
	if !ok {
		t.Fatal("expected remember cookie saved in session")
	}
	saved, ok := raw.([]impersonate.RememberCookie)
	if !ok || len(saved) != 1 || saved[0].Name != "remember_web_59ba36addc2b2f9401580f014c7f58ea4e30989d" || saved[0].Value != "encrypted-admin-cookie" {
		t.Fatalf("unexpected saved cookie: %#v", raw)
	}
	if len(jar.Forgotten) != 1 || jar.Forgotten[0] != saved[0].Name {
		t.Fatalf("expected remember cookie forgotten during impersonation, got %v", jar.Forgotten)
	}

	if err := mgr.Leave(ctx); err != nil {
		t.Fatalf("Leave: %v", err)
	}
	if sess.Has(impersonate.DefaultRememberPrefix) {
		t.Fatal("expected remember cookie entry cleared from session on Leave")
	}
	if jar.Queued[saved[0].Name] != "encrypted-admin-cookie" {
		t.Fatalf("expected remember cookie restored on response, got %+v", jar.Queued)
	}
}

func TestLeaveFailsClosedOnCorruptStateOrDeletedImpersonator(t *testing.T) {
	t.Parallel()

	t.Run("corrupt partial session state", func(t *testing.T) {
		ctx, _, member, _, _, webGuard, _, _, _, sess, _, _, mgr := newTestFixture()
		webGuard.Login(member)
		sess.Put(impersonate.DefaultSessionKey, "admin@example.test")
		// Missing impersonator_guard and impersonator_guard_using.
		err := mgr.Leave(ctx)
		if !errors.Is(err, impersonate.ErrCorruptState) {
			t.Fatalf("err = %v, want ErrCorruptState", err)
		}
		if mgr.HasAnyImpersonationState() {
			t.Fatal("expected corrupt state cleared")
		}
		if webGuard.Check(ctx) {
			t.Fatal("expected active guard logged out on corrupt Leave state")
		}
		if sess.Regenerations == 0 {
			t.Fatal("expected session regenerated on fail-closed cleanup")
		}
	})

	t.Run("deleted impersonator fails closed", func(t *testing.T) {
		ctx, admin, member, _, _, webGuard, _, _, _, sess, _, _, mgr := newTestFixture()
		webGuard.Login(admin)
		if err := mgr.Take(ctx, admin, member, "web"); err != nil {
			t.Fatalf("Take: %v", err)
		}
		// Delete admin account while impersonating member.
		webGuard.RemoveUser(admin.ID)

		err := mgr.Leave(ctx)
		if !errors.Is(err, impersonate.ErrUserNotFound) {
			t.Fatalf("err = %v, want ErrUserNotFound", err)
		}
		if mgr.HasAnyImpersonationState() {
			t.Fatal("expected impersonation keys cleared")
		}
		if webGuard.Check(ctx) {
			t.Fatal("expected victim session logged out when impersonator no longer exists")
		}
		if sess.Regenerations != 2 {
			t.Fatalf("expected session regenerated on fail-closed Leave, got %d", sess.Regenerations)
		}
	})
}

func TestFindUserByIDAndProviderErrors(t *testing.T) {
	t.Parallel()
	ctx, admin, _, _, _, _, _, _, _, _, _, _, mgr := newTestFixture()

	u, err := mgr.FindUserByID(ctx, admin.ID, "")
	if err != nil || u.AuthIdentifier() != admin.ID {
		t.Fatalf("FindUserByID default guard = (%v, %v)", u, err)
	}

	if _, err := mgr.FindUserByID(ctx, "missing@example.test", "web"); !errors.Is(err, impersonate.ErrUserNotFound) {
		t.Fatalf("missing user err = %v, want ErrUserNotFound", err)
	}

	_, err = mgr.FindUserByID(ctx, admin.ID, "unknown")
	if !errors.Is(err, impersonate.ErrMissingUserProvider) || !strings.Contains(err.Error(), "Missing user provider for guard unknown") {
		t.Fatalf("missing provider err = %v", err)
	}

	_, err = mgr.FindUserByID(ctx, admin.ID, "broken")
	if !errors.Is(err, impersonate.ErrInvalidUserProvider) || !strings.Contains(err.Error(), "Invalid user provider for guard broken") {
		t.Fatalf("invalid provider err = %v", err)
	}

	// Verify nil-guard fallback when a custom GuardRegistry returns (nil, nil).
	nilReg := nilGuardRegistry{}
	mgrNil, err := impersonate.NewManager(impersonate.DefaultConfig(), impersonatetest.NewSession(), nilReg)
	if err != nil {
		t.Fatalf("NewManager(nilReg): %v", err)
	}
	if _, err := mgrNil.FindUserByID(ctx, admin.ID, "ghost"); !errors.Is(err, impersonate.ErrMissingUserProvider) {
		t.Fatalf("nil guard err = %v, want ErrMissingUserProvider", err)
	}
}

type nilGuardRegistry struct{}

func (nilGuardRegistry) Guard(string) (impersonate.Guard, error) { return nil, nil }
func (nilGuardRegistry) GuardNames() []string                    { return []string{"ghost"} }

func TestRedirectsAndSanitizeBackURL(t *testing.T) {
	t.Parallel()
	_, _, _, _, _, _, _, _, _, sess, _, _, mgr := newTestFixture()

	routes := map[string]string{
		"dashboard": "/dashboard",
		"admin":     "https://app.example.test/admin/users?page=2",
		"evil":      "https://evil.example/steal",
	}
	lookup := func(name string) (string, bool) {
		v, ok := routes[name]
		return v, ok
	}

	loc, isBack, err := mgr.TakeRedirectTo(lookup, "app.example.test")
	if err != nil || isBack || loc != "/" {
		t.Fatalf("default TakeRedirectTo = (%q, %v, %v)", loc, isBack, err)
	}

	// Session override for LeaveRedirectTo is consumed once.
	sess.Put(impersonate.LeaveRedirectToSessionKey, "admin")
	loc, isBack, err = mgr.LeaveRedirectTo(lookup, "app.example.test")
	if err != nil || isBack || loc != "/admin/users?page=2" {
		t.Fatalf("session override LeaveRedirectTo = (%q, %v, %v)", loc, isBack, err)
	}
	if sess.Has(impersonate.LeaveRedirectToSessionKey) {
		t.Fatal("expected LeaveRedirectToSessionKey forgotten after read")
	}

	// Malicious session override must be rejected.
	sess.Put(impersonate.LeaveRedirectToSessionKey, "https://evil.example/phish")
	if _, _, err := mgr.LeaveRedirectTo(lookup, "app.example.test"); !errors.Is(err, impersonate.ErrInvalidRedirect) {
		t.Fatalf("expected ErrInvalidRedirect for external override, got %v", err)
	}

	// Route resolving to off-origin host must be rejected.
	if _, _, err := impersonate.ResolveRedirectTarget("evil", lookup, "app.example.test"); !errors.Is(err, impersonate.ErrInvalidRedirect) {
		t.Fatalf("expected ErrInvalidRedirect for off-origin route, got %v", err)
	}

	// SanitizeBackURL never redirects off-origin.
	if got := impersonate.SanitizeBackURL("https://evil.example/x", "https://app.example.test/users?q=1", "app.example.test"); got != "/users?q=1" {
		t.Fatalf("SanitizeBackURL = %q, want /users?q=1", got)
	}
	if got := impersonate.SanitizeBackURL("//evil.example/x", "javascript:alert(1)", "app.example.test"); got != "/" {
		t.Fatalf("SanitizeBackURL fallback = %q, want /", got)
	}
}

func TestHelpersAndClear(t *testing.T) {
	t.Parallel()
	ctx, admin, member, superAdmin, _, webGuard, _, _, _, sess, _, _, mgr := newTestFixture()

	if mgr.CanImpersonate(ctx, "") || mgr.CanBeImpersonated(ctx, member, "") || mgr.IsImpersonatingOnGuard(ctx, "") {
		t.Fatal("expected all helpers false for guest")
	}

	webGuard.Login(admin)
	if !mgr.CanImpersonate(ctx, "") {
		t.Fatal("expected admin CanImpersonate == true")
	}
	if !mgr.CanBeImpersonated(ctx, member, "") {
		t.Fatal("expected member CanBeImpersonated == true for admin")
	}
	if mgr.CanBeImpersonated(ctx, admin, "") {
		t.Fatal("expected self CanBeImpersonated == false")
	}
	if mgr.CanBeImpersonated(ctx, superAdmin, "") {
		t.Fatal("expected superAdmin CanBeImpersonated == false")
	}

	if err := mgr.Take(ctx, admin, member, "web"); err != nil {
		t.Fatalf("Take: %v", err)
	}
	if !mgr.IsImpersonatingOnGuard(ctx, "web") {
		t.Fatal("expected IsImpersonatingOnGuard == true")
	}
	if mgr.CanImpersonate(ctx, "web") {
		t.Fatal("expected member CanImpersonate == false while impersonated")
	}
	if mgr.CanBeImpersonated(ctx, member, "web") {
		t.Fatal("expected CanBeImpersonated(self) == false while impersonated")
	}

	sess.Put(impersonate.LeaveRedirectToSessionKey, "/after")
	mgr.Clear()
	if mgr.IsImpersonating() || mgr.HasAnyImpersonationState() || sess.Has(impersonate.LeaveRedirectToSessionKey) {
		t.Fatal("Clear did not remove all impersonation keys")
	}
}

func TestSessionRegenerateFailureAbortsTransition(t *testing.T) {
	t.Parallel()
	ctx, admin, member, _, _, webGuard, _, _, _, sess, _, _, mgr := newTestFixture()
	webGuard.Login(admin)
	sess.RegenerateErr = errors.New("store unavailable")

	if err := mgr.Take(ctx, admin, member, "web"); !errors.Is(err, impersonate.ErrSessionRegenerate) {
		t.Fatalf("err = %v, want ErrSessionRegenerate", err)
	}
	if mgr.IsImpersonating() || webGuard.User(ctx).AuthIdentifier() != admin.ID {
		t.Fatal("failed Regenerate must leave original auth untouched")
	}
}

type prefixSealer struct{}

func (prefixSealer) Seal(plain string) (string, error) { return "SEALED:" + plain, nil }
func (prefixSealer) Open(cipher string) (string, bool) {
	return strings.CutPrefix(cipher, "SEALED:")
}

func TestSecurityGateRegressionsCore(t *testing.T) {
	t.Parallel()

	t.Run("direct Take ignores forged caller policy attributes on actor and target", func(t *testing.T) {
		ctx, admin, member, superAdmin, _, webGuard, _, _, _, _, _, _, mgr := newTestFixture()
		// Logged in as non-admin member; pass forged struct claiming AllowTake=true with member's ID.
		webGuard.Login(member)
		forgedActor := &impersonatetest.User{
			ID:           member.ID,
			PasswordHash: member.PasswordHash,
			AllowTake:    true,
			AllowTarget:  true,
		}
		if err := mgr.Take(ctx, forgedActor, admin, "web"); !errors.Is(err, impersonate.ErrCannotImpersonate) {
			t.Fatalf("forged actor err = %v, want ErrCannotImpersonate", err)
		}

		// Logged in as real admin; pass forged target struct for superAdmin claiming AllowTarget=true.
		webGuard.Login(admin)
		forgedTarget := &impersonatetest.User{
			ID:           superAdmin.ID,
			PasswordHash: superAdmin.PasswordHash,
			AllowTake:    false,
			AllowTarget:  true,
		}
		if err := mgr.Take(ctx, admin, forgedTarget, "web"); !errors.Is(err, impersonate.ErrCannotBeImpersonated) {
			t.Fatalf("forged target err = %v, want ErrCannotBeImpersonated", err)
		}
	})

	t.Run("rejects ambiguous multi-guard authentication on Take", func(t *testing.T) {
		ctx, admin, member, _, _, webGuard, adminGuard, _, _, _, _, _, mgr := newTestFixture()
		webGuard.Login(admin)
		adminGuard.Login(admin)
		if err := mgr.Take(ctx, admin, member, "web"); !errors.Is(err, impersonate.ErrMultipleGuardsAuthenticated) {
			t.Fatalf("multi-guard Take err = %v, want ErrMultipleGuardsAuthenticated", err)
		}
	})

	t.Run("Leave rejects out-of-band login even with same target ID", func(t *testing.T) {
		ctx, admin, member, _, _, webGuard, _, _, _, sess, _, _, mgr := newTestFixture()
		webGuard.Login(admin)
		if err := mgr.Take(ctx, admin, member, "web"); err != nil {
			t.Fatalf("Take: %v", err)
		}
		// Simulate independent login regenerating session ID while keeping member logged in.
		_ = sess.Regenerate()
		if mgr.IsImpersonating() {
			t.Fatal("unexpected impersonation after session rotation")
		}
		if err := mgr.Leave(ctx); !errors.Is(err, impersonate.ErrCorruptState) {
			t.Fatalf("Leave after independent session regen err = %v, want ErrCorruptState", err)
		}
		if webGuard.Check(ctx) {
			t.Fatal("expected active guard logged out on fail-closed Leave")
		}
	})

	t.Run("Leave rejects missing or corrupt actor credential digest and Take rejects passwordless actor by default", func(t *testing.T) {
		ctx := context.Background()
		pwless := &impersonatetest.User{ID: "p1", AllowTake: true, AllowTarget: true}
		target := &impersonatetest.User{ID: "p2", PasswordHash: "h2", AllowTake: false, AllowTarget: true}
		g := impersonatetest.NewGuard("web", pwless, target)
		g.Login(pwless)
		mgr, err := impersonate.NewManager(impersonate.DefaultConfig(), impersonatetest.NewSession(), impersonatetest.NewGuardRegistry(g))
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		if err := mgr.Take(ctx, pwless, target, "web"); !errors.Is(err, impersonate.ErrMissingCredential) {
			t.Fatalf("passwordless actor err = %v, want ErrMissingCredential", err)
		}

		// With explicit AllowPasswordlessActors, Take and Leave succeed.
		cfg := impersonate.DefaultConfig()
		cfg.AllowPasswordlessActors = true
		sess2 := impersonatetest.NewSession()
		mgr2, err := impersonate.NewManager(cfg, sess2, impersonatetest.NewGuardRegistry(g))
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		if err := mgr2.Take(ctx, pwless, target, "web"); err != nil {
			t.Fatalf("passwordless opt-in Take: %v", err)
		}
		// Corrupt/remove the actor credential key -> Leave must fail closed!
		sess2.Forget("_impersonate_actor_credential")
		if err := mgr2.Leave(ctx); !errors.Is(err, impersonate.ErrCorruptState) {
			t.Fatalf("missing credential digest on Leave err = %v, want ErrCorruptState", err)
		}
	})

	t.Run("present-but-nil markers detected and failed logout retains quarantine markers", func(t *testing.T) {
		ctx, admin, member, _, _, webGuard, _, _, _, sess, _, _, mgr := newTestFixture()
		sess.Put(impersonate.DefaultSessionKey, nil)
		if !mgr.HasAnyImpersonationState() {
			t.Fatal("present-but-nil session key must be detected by HasAnyImpersonationState")
		}
		sess.Forget(impersonate.DefaultSessionKey)

		webGuard.Login(admin)
		if err := mgr.Take(ctx, admin, member, "web"); err != nil {
			t.Fatalf("Take: %v", err)
		}
		// Force both QuietLogout and Invalidate to fail during fail-closed cleanup.
		webGuard.LogoutErr = errors.New("logout failed")
		sess.InvalidateErr = errors.New("invalidate failed")
		sess.Forget("_impersonate_actor_credential")

		if err := mgr.Leave(ctx); !errors.Is(err, impersonate.ErrCorruptState) {
			t.Fatalf("Leave err = %v, want ErrCorruptState", err)
		}
		if !mgr.IsQuarantined() {
			t.Fatal("failed logout cleanup must set explicit _impersonate_quarantined marker")
		}
		if !mgr.HasAnyImpersonationState() {
			t.Fatal("failed logout cleanup must retain quarantine markers so protection stays active")
		}
	})

	t.Run("multiple remember cookies sealed at rest and all expired on Take", func(t *testing.T) {
		ctx, admin, member, _, _, webGuard, _, _, reg, sess, jar, _, _ := newTestFixture()
		jar.Incoming["remember_web"] = "tok-1"
		jar.Incoming["remember_web_legacy"] = "tok-2"
		cfg := impersonate.DefaultConfig()
		cfg.RememberPrefix = "custom_rem"
		cfg.AdditionalRememberPrefixes = []string{"remember_web"}
		jar.Incoming["custom_rem_1"] = "tok-3"
		webGuard.Login(admin)

		mgr, err := impersonate.NewManager(cfg, sess, reg, impersonate.WithCookieJar(jar), impersonate.WithCookieSealer(prefixSealer{}))
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		if err := mgr.Take(ctx, admin, member, "web"); err != nil {
			t.Fatalf("Take: %v", err)
		}
		if len(jar.Forgotten) != 3 {
			t.Fatalf("expected all 3 remember cookies forgotten, got %v", jar.Forgotten)
		}
		raw, _ := sess.Get("custom_rem")
		sealed := raw.([]impersonate.RememberCookie)
		for _, rc := range sealed {
			if !strings.HasPrefix(rc.Value, "SEALED:") {
				t.Fatalf("expected sealed value in session, got %q", rc.Value)
			}
		}
		if err := mgr.Leave(ctx); err != nil {
			t.Fatalf("Leave: %v", err)
		}
		if jar.Queued["remember_web"] != "tok-1" || jar.Queued["remember_web_legacy"] != "tok-2" || jar.Queued["custom_rem_1"] != "tok-3" {
			t.Fatalf("restored cookies = %+v", jar.Queued)
		}
	})

	t.Run("GrantStore serializes concurrent Leave so only one succeeds", func(t *testing.T) {
		ctx, admin, member, _, _, webGuard, _, _, reg, sess, _, _, _ := newTestFixture()
		store := impersonate.NewMemoryGrantStore()
		webGuard.Login(admin)
		mgr, err := impersonate.NewManager(impersonate.DefaultConfig(), sess, reg, impersonate.WithGrantStore(store))
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		if err := mgr.Take(ctx, admin, member, "web"); err != nil {
			t.Fatalf("Take: %v", err)
		}
		// Clone snapshot to simulate a racing second request with the same session.
		snap := impersonatetest.NewSession()
		snap.SessionID = sess.ID()
		for k, v := range sess.All() {
			snap.Put(k, v)
		}
		g2 := impersonatetest.NewGuard("web", admin, member)
		g2.Login(member)
		mgr2, err := impersonate.NewManager(impersonate.DefaultConfig(), snap, impersonatetest.NewGuardRegistry(g2), impersonate.WithGrantStore(store))
		if err != nil {
			t.Fatalf("NewManager 2: %v", err)
		}
		if err := mgr.Leave(ctx); err != nil {
			t.Fatalf("first Leave: %v", err)
		}
		if err := mgr2.Leave(ctx); !errors.Is(err, impersonate.ErrCorruptState) {
			t.Fatalf("replayed/concurrent second Leave err = %v, want ErrCorruptState", err)
		}
	})

	t.Run("EventDispatchError reports committed transition when listener fails", func(t *testing.T) {
		ctx, admin, member, _, _, webGuard, _, _, reg, sess, _, events, _ := newTestFixture()
		events.TakeErr = errors.New("audit sink down")
		webGuard.Login(admin)
		mgr, err := impersonate.NewManager(impersonate.DefaultConfig(), sess, reg, impersonate.WithEventDispatcher(events))
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		err = mgr.Take(ctx, admin, member, "web")
		var evErr *impersonate.EventDispatchError
		if !errors.As(err, &evErr) || !evErr.Committed || evErr.Event != "TakeImpersonation" {
			t.Fatalf("expected committed EventDispatchError, got %v", err)
		}
		if !mgr.IsImpersonating() {
			t.Fatal("expected transition committed despite listener error")
		}
	})

	t.Run("config rejects reserved namespaces, dotted keys, and nil-guard returns MissingUserProvider", func(t *testing.T) {
		for _, bad := range []string{"_auth", "_auth_x", "_impersonate_x", "errors", "url", "a.b", "password_hash_web"} {
			cfg := impersonate.DefaultConfig()
			cfg.SessionKey = bad
			if err := cfg.Validate(); !errors.Is(err, impersonate.ErrInvalidConfig) {
				t.Fatalf("SessionKey=%q: expected ErrInvalidConfig, got %v", bad, err)
			}
		}

		ctx, admin, _, _, _, _, _, _, reg, _, _, _, mgr := newTestFixture()
		reg.MarkNilGuard("nilguard")
		if _, err := mgr.FindUserByID(ctx, admin.ID, "nilguard"); !errors.Is(err, impersonate.ErrMissingUserProvider) {
			t.Fatalf("nil guard err = %v, want ErrMissingUserProvider", err)
		}
	})

	t.Run("deleted or provider-failing actor cannot fall back to guard snapshot", func(t *testing.T) {
		ctx, admin, member, _, _, webGuard, _, _, reg, sess, _, _, _ := newTestFixture()
		webGuard.Login(admin)
		webGuard.RemoveUser(admin.ID) // Actor deleted from provider while still logged in.
		mgr, err := impersonate.NewManager(impersonate.DefaultConfig(), sess, reg)
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		if err := mgr.Take(ctx, admin, member, "web"); !errors.Is(err, impersonate.ErrUnauthenticated) {
			t.Fatalf("deleted actor err = %v, want ErrUnauthenticated", err)
		}
		if mgr.IsImpersonating() {
			t.Fatal("deleted actor must not enter impersonation")
		}

		// Provider returning an error must fail Take instead of falling back.
		errGuard := &failingLookupGuard{Guard: impersonatetest.NewGuard("web", admin, member), findErr: errors.New("db offline")}
		errGuard.Login(admin)
		mgrErr, err := impersonate.NewManager(impersonate.DefaultConfig(), impersonatetest.NewSession(), mapGuardRegistry{"web": errGuard})
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		if err := mgrErr.Take(ctx, admin, member, "web"); err == nil || !strings.Contains(err.Error(), "db offline") {
			t.Fatalf("provider error on actor lookup = %v, want db offline", err)
		}
	})

	t.Run("failed cross-guard Take rollback quarantines when target logout fails", func(t *testing.T) {
		ctx, admin, _, _, _, webGuard, _, _, _, sess, _, _, _ := newTestFixture()
		targetOnAdmin := &impersonatetest.User{ID: "admin-target@example.test", PasswordHash: "hash-t", AllowTarget: true}
		adminGuard := impersonatetest.NewGuard("admin", targetOnAdmin)
		webGuard.Login(admin)
		adminGuard.LogoutErr = errors.New("target logout failed")
		failStore := &failingCreateGrantStore{MemoryGrantStore: impersonate.NewMemoryGrantStore(), createErr: errors.New("grant db down")}
		reg := impersonatetest.NewGuardRegistry(webGuard, adminGuard)
		mgr, err := impersonate.NewManager(impersonate.DefaultConfig(), sess, reg, impersonate.WithGrantStore(failStore))
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		err = mgr.Take(ctx, admin, targetOnAdmin, "admin")
		if err == nil || !strings.Contains(err.Error(), "grant db down") {
			t.Fatalf("Take err = %v, want grant db down", err)
		}
		if !mgr.IsQuarantined() || !mgr.HasAnyImpersonationState() {
			t.Fatal("failed target logout during grant-creation rollback must retain quarantine")
		}

		// Also cover QuietLogin mutating state before returning an error while QuietLogout fails.
		sess2 := impersonatetest.NewSession()
		w2 := impersonatetest.NewGuard("web", admin)
		w2.Login(admin)
		dirtyTarget := &dirtyLoginGuard{Guard: impersonatetest.NewGuard("admin", targetOnAdmin), loginErr: errors.New("partial login")}
		dirtyTarget.LogoutErr = errors.New("cannot undo dirty login")
		mgr2, err := impersonate.NewManager(impersonate.DefaultConfig(), sess2, mapGuardRegistry{"web": w2, "admin": dirtyTarget})
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		err = mgr2.Take(ctx, admin, targetOnAdmin, "admin")
		if err == nil || !strings.Contains(err.Error(), "partial login") {
			t.Fatalf("Take err = %v, want partial login", err)
		}
		if !mgr2.IsQuarantined() || !mgr2.HasAnyImpersonationState() {
			t.Fatal("incomplete QuietLogin rollback must retain quarantine")
		}
	})

	t.Run("bounded MemoryGrantStore expires claims and grants and revokes sessions", func(t *testing.T) {
		now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
		store := impersonate.NewMemoryGrantStore(
			impersonate.WithClock(func() time.Time { return now }),
			impersonate.WithGrantTTL(10*time.Minute),
			impersonate.WithClaimTTL(10*time.Minute),
			impersonate.WithMaxEntries(2),
		)
		ctx := context.Background()
		if ok, err := store.ClaimSourceSession(ctx, ""); ok || !errors.Is(err, impersonate.ErrCorruptState) {
			t.Fatalf("empty source claim = (%v, %v), want (false, ErrCorruptState)", ok, err)
		}
		for _, id := range []string{"s1", "s2", "s3"} {
			ok, err := store.ClaimSourceSession(ctx, id)
			if !ok || err != nil {
				t.Fatalf("ClaimSourceSession(%s) = (%v, %v)", id, ok, err)
			}
		}
		if _, claims, _ := store.Stats(); claims > 2 {
			t.Fatalf("claims exceeded MaxEntries=2: got %d", claims)
		}
		if err := store.Create(ctx, impersonate.Grant{Token: "t1", SessionID: "post-1"}); err != nil {
			t.Fatalf("Create: %v", err)
		}
		if err := store.RevokeSession(ctx, "post-1"); err != nil {
			t.Fatalf("RevokeSession: %v", err)
		}
		if _, ok, err := store.Consume(ctx, "t1"); ok || err != nil {
			t.Fatalf("revoked grant must not consume: ok=%v err=%v", ok, err)
		}
		now = now.Add(11 * time.Minute)
		if g, c, r := store.Stats(); g != 0 || c != 0 || r != 0 {
			t.Fatalf("expected all expired entries pruned, got grants=%d claims=%d revoked=%d", g, c, r)
		}
	})

	t.Run("empty session ID fails closed when GrantStore or session binding is expected", func(t *testing.T) {
		ctx, admin, member, _, _, webGuard, _, _, reg, _, _, _, _ := newTestFixture()
		webGuard.Login(admin)
		noIDSession := &idlessSession{Session: impersonatetest.NewSession()}
		store := impersonate.NewMemoryGrantStore()
		mgr, err := impersonate.NewManager(impersonate.DefaultConfig(), noIDSession, reg, impersonate.WithGrantStore(store))
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		if err := mgr.Take(ctx, admin, member, "web"); !errors.Is(err, impersonate.ErrCorruptState) {
			t.Fatalf("Take without session ID + GrantStore err = %v, want ErrCorruptState", err)
		}

		// Session with stored _impersonate_session_id but empty current ID must fail closed on Leave.
		sess := impersonatetest.NewSession()
		mgr2, err := impersonate.NewManager(impersonate.DefaultConfig(), sess, reg)
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		if err := mgr2.Take(ctx, admin, member, "web"); err != nil {
			t.Fatalf("Take: %v", err)
		}
		sess.SessionID = ""
		if err := mgr2.Leave(ctx); !errors.Is(err, impersonate.ErrCorruptState) {
			t.Fatalf("Leave with empty current session ID err = %v, want ErrCorruptState", err)
		}
	})

	t.Run("RequireSealedRememberCookies fails closed without sealer and Config isolates slices and guard hash keys", func(t *testing.T) {
		ctx, admin, member, _, _, webGuard, _, _, reg, sess, jar, _, _ := newTestFixture()
		jar.Incoming["remember_web"] = "secret-remember"
		webGuard.Login(admin)

		cfg := impersonate.DefaultConfig()
		cfg.RequireSealedRememberCookies = true
		cfg.AdditionalRememberPrefixes = []string{"custom_rem"}
		mgr, err := impersonate.NewManager(cfg, sess, reg, impersonate.WithCookieJar(jar))
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		if err := mgr.Take(ctx, admin, member, "web"); !errors.Is(err, impersonate.ErrRememberSealRequired) {
			t.Fatalf("missing sealer err = %v, want ErrRememberSealRequired", err)
		}

		// Config() must return a cloned slice.
		c1 := mgr.Config()
		c1.AdditionalRememberPrefixes[0] = "mutated"
		if mgr.Config().AdditionalRememberPrefixes[0] != "custom_rem" {
			t.Fatal("Manager.Config() returned shared AdditionalRememberPrefixes slice")
		}

		// password_hash_ is reserved even when PasswordHashPrefix is customized.
		badCfg := impersonate.DefaultConfig()
		badCfg.PasswordHashPrefix = "custom_ph_"
		badCfg.SessionKey = "password_hash_web"
		if err := badCfg.Validate(); !errors.Is(err, impersonate.ErrInvalidConfig) {
			t.Fatalf("expected password_hash_ reserved regardless of custom prefix, got %v", err)
		}

		// ValidateForGuards catches collision with custom guard's derived password-hash key.
		badGuardCfg := impersonate.DefaultConfig()
		badGuardCfg.PasswordHashPrefix = "ph_"
		badGuardCfg.SessionKey = "ph_admin"
		if err := badGuardCfg.ValidateForGuards("web", "admin"); !errors.Is(err, impersonate.ErrInvalidConfig) {
			t.Fatalf("expected per-guard password_hash key collision rejected, got %v", err)
		}

		// Cross-type CanBeImpersonated allows equal ID on distinct model type.
		otherType := distinctModelUser{id: admin.ID}
		if !mgr.CanBeImpersonated(ctx, otherType, "web") {
			t.Fatal("expected distinct model type with same ID to be impersonatable when policy allows")
		}
	})
}

type mapGuardRegistry map[string]impersonate.Guard

func (r mapGuardRegistry) Guard(name string) (impersonate.Guard, error) {
	g, ok := r[name]
	if !ok {
		return nil, &impersonate.GuardError{Kind: impersonate.ErrMissingUserProvider, Guard: name}
	}
	return g, nil
}

func (r mapGuardRegistry) GuardNames() []string {
	names := make([]string, 0, len(r))
	for k := range r {
		names = append(names, k)
	}
	return names
}

type failingLookupGuard struct {
	*impersonatetest.Guard
	findErr error
}

func (g *failingLookupGuard) FindUserByID(_ context.Context, _ string) (impersonate.User, error) {
	return nil, g.findErr
}

type failingCreateGrantStore struct {
	*impersonate.MemoryGrantStore
	createErr error
}

func (s *failingCreateGrantStore) Create(_ context.Context, _ impersonate.Grant) error {
	return s.createErr
}

type dirtyLoginGuard struct {
	*impersonatetest.Guard
	loginErr error
}

func (g *dirtyLoginGuard) QuietLogin(ctx context.Context, user impersonate.User) error {
	_ = g.Guard.QuietLogin(ctx, user)
	return g.loginErr
}

type idlessSession struct {
	*impersonatetest.Session
}

func (idlessSession) ID() string { return "" }

type distinctModelUser struct{ id string }

func (u distinctModelUser) AuthIdentifier() string  { return u.id }
func (u distinctModelUser) CanBeImpersonated() bool { return true }
