package impersonate

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// actorCredentialSessionKey stores a SHA-256 digest of the impersonator's
// password hash at Take time so Leave fails closed if the impersonator's
// credentials changed while impersonation was active.
const actorCredentialSessionKey = "_impersonate_actor_credential"

// Option configures a [Manager] constructed with [NewManager].
type Option func(*Manager)

// WithPolicy sets explicit authorization callbacks on the [Manager].
func WithPolicy(policy Policy) Option {
	return func(m *Manager) {
		m.policy = policy
	}
}

// WithCookieJar attaches a [CookieJar] so the impersonator's remember-me cookie
// is saved in the session on Take, expired during impersonation, and restored
// on Leave.
func WithCookieJar(jar CookieJar) Option {
	return func(m *Manager) {
		m.cookies = jar
	}
}

// WithEventDispatcher attaches an [EventDispatcher] to receive [TakeEvent] and
// [LeaveEvent] notifications.
func WithEventDispatcher(dispatcher EventDispatcher) Option {
	return func(m *Manager) {
		m.events = dispatcher
	}
}

// Manager coordinates session-based user impersonation, mirroring PHP's
// Lab404\Impersonate\Services\ImpersonateManager with security-hardened
// enforcement of both policy hooks, self/nested impersonation denial, session
// regeneration on Take and Leave, remember-me isolation, and password-hash
// session key synchronization.
type Manager struct {
	config  Config
	session Session
	guards  GuardRegistry
	policy  Policy
	cookies CookieJar
	events  EventDispatcher
}

// NewManager validates cfg and constructs a [Manager] bound to session and guards.
// Zero-value string fields in cfg default to the values from [DefaultConfig].
func NewManager(cfg Config, session Session, guards GuardRegistry, opts ...Option) (*Manager, error) {
	if session == nil {
		return nil, ErrNoSession
	}
	if guards == nil {
		return nil, fmt.Errorf("%w: guard registry is required", ErrInvalidConfig)
	}
	cfg = cfg.withDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	m := &Manager{
		config:  cfg,
		session: session,
		guards:  guards,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(m)
		}
	}
	return m, nil
}

// Config returns a copy of the manager's validated configuration.
func (m *Manager) Config() Config {
	return m.config
}

// SessionKey returns the configured session key for the impersonator ID.
// Corresponds to PHP's ImpersonateManager::getSessionKey().
func (m *Manager) SessionKey() string {
	return m.config.SessionKey
}

// SessionGuard returns the configured session key for the impersonator's guard.
// Corresponds to PHP's ImpersonateManager::getSessionGuard().
func (m *Manager) SessionGuard() string {
	return m.config.SessionGuard
}

// SessionGuardUsing returns the configured session key for the target guard.
// Corresponds to PHP's ImpersonateManager::getSessionGuardUsing().
func (m *Manager) SessionGuardUsing() string {
	return m.config.SessionGuardUsing
}

// DefaultSessionGuard returns the default impersonator guard name.
// Corresponds to PHP's ImpersonateManager::getDefaultSessionGuard().
func (m *Manager) DefaultSessionGuard() string {
	return m.config.DefaultImpersonatorGuard
}

// FindUserByID looks up a user by identifier on guardName (or the default guard
// when guardName is empty). Corresponds to PHP's ImpersonateManager::findUserById().
func (m *Manager) FindUserByID(ctx context.Context, id, guardName string) (User, error) {
	if err := ValidateUserID(id); err != nil {
		return nil, err
	}
	if guardName == "" {
		guardName = m.config.DefaultImpersonatorGuard
	}
	if err := ValidateGuardName(guardName); err != nil {
		return nil, err
	}

	g, err := m.guards.Guard(guardName)
	if err != nil {
		return nil, err
	}
	if g == nil {
		return nil, &GuardError{Kind: ErrMissingUserProvider, Guard: guardName}
	}

	u, err := g.FindUserByID(ctx, id)
	if err != nil {
		if errors.Is(err, ErrUserNotFound) {
			return nil, ErrUserNotFound
		}
		return nil, err
	}
	if u == nil {
		return nil, ErrUserNotFound
	}
	return u, nil
}

// IsImpersonating reports whether an impersonation session is active.
// Corresponds to PHP's ImpersonateManager::isImpersonating().
func (m *Manager) IsImpersonating() bool {
	if m == nil || m.session == nil {
		return false
	}
	id, ok := m.ImpersonatorID()
	return ok && id != ""
}

// HasAnyImpersonationState reports whether any impersonation session key is
// present, including incomplete or corrupt state.
func (m *Manager) HasAnyImpersonationState() bool {
	if m == nil || m.session == nil {
		return false
	}
	return m.session.Has(m.config.SessionKey) ||
		m.session.Has(m.config.SessionGuard) ||
		m.session.Has(m.config.SessionGuardUsing)
}

// ImpersonatorID returns the original impersonator's identifier from the session.
// Corresponds to PHP's ImpersonateManager::getImpersonatorId().
func (m *Manager) ImpersonatorID() (string, bool) {
	return m.sessionString(m.config.SessionKey)
}

// ImpersonatorGuardName returns the original impersonator's guard name from the session.
// Corresponds to PHP's ImpersonateManager::getImpersonatorGuardName().
func (m *Manager) ImpersonatorGuardName() (string, bool) {
	return m.sessionString(m.config.SessionGuard)
}

// ImpersonatorGuardUsingName returns the guard name used while impersonating.
// Corresponds to PHP's ImpersonateManager::getImpersonatorGuardUsingName().
func (m *Manager) ImpersonatorGuardUsingName() (string, bool) {
	return m.sessionString(m.config.SessionGuardUsing)
}

// Impersonator loads the original impersonator user from their guard provider,
// or returns (nil, nil) when not impersonating.
// Corresponds to PHP's ImpersonateManager::getImpersonator().
func (m *Manager) Impersonator(ctx context.Context) (User, error) {
	id, ok := m.ImpersonatorID()
	if !ok || id == "" {
		return nil, nil
	}
	guardName, ok := m.ImpersonatorGuardName()
	if !ok || guardName == "" {
		return nil, ErrCorruptState
	}
	return m.FindUserByID(ctx, id, guardName)
}

// CurrentAuthGuardName returns the first configured guard that currently has an
// authenticated user, or "" if no guard is authenticated.
// Corresponds to PHP's ImpersonateManager::getCurrentAuthGuardName().
func (m *Manager) CurrentAuthGuardName(ctx context.Context) string {
	for _, name := range m.guards.GuardNames() {
		g, err := m.guards.Guard(name)
		if err != nil || g == nil {
			continue
		}
		if g.Check(ctx) {
			return name
		}
	}
	return ""
}

// Take starts impersonating to as from on guardName (defaulting to
// [Config.DefaultImpersonatorGuard]).
//
// Security invariants enforced unconditionally on every call:
//   - Actor must be non-nil, have a valid ID, and match the currently
//     authenticated user on the active guard.
//   - Nested impersonation is rejected ([ErrAlreadyImpersonating]).
//   - Self-impersonation on the same guard is rejected ([ErrSelfImpersonation]).
//   - Both CanImpersonate (on from) and CanBeImpersonated (on to) must allow
//     the transition ([ErrCannotImpersonate], [ErrCannotBeImpersonated]).
//   - Session ID and CSRF token are regenerated ([Session.Regenerate]).
//   - Any matching remember-me cookie is saved in the session and expired from
//     the browser during impersonation.
//   - Password-hash session keys are synchronized to the impersonated user.
//
// Corresponds to PHP's ImpersonateManager::take().
func (m *Manager) Take(ctx context.Context, from, to User, guardName string) error {
	if from == nil {
		return ErrUnauthenticated
	}
	fromID := from.AuthIdentifier()
	if err := ValidateUserID(fromID); err != nil {
		return fmt.Errorf("%w: %v", ErrUnauthenticated, err)
	}
	if to == nil {
		return ErrUserNotFound
	}
	toID := to.AuthIdentifier()
	if err := ValidateUserID(toID); err != nil {
		return err
	}

	if guardName == "" {
		guardName = m.config.DefaultImpersonatorGuard
	}
	if err := ValidateGuardName(guardName); err != nil {
		return err
	}

	// Block nested impersonation (including any partial/corrupt impersonation state).
	if m.HasAnyImpersonationState() {
		return ErrAlreadyImpersonating
	}

	// Verify active authenticated guard and ensure actor matches the active user.
	currentGuardName := m.CurrentAuthGuardName(ctx)
	if currentGuardName == "" {
		return ErrUnauthenticated
	}
	fromGuard, err := m.guards.Guard(currentGuardName)
	if err != nil {
		return err
	}
	if fromGuard == nil {
		return &GuardError{Kind: ErrMissingUserProvider, Guard: currentGuardName}
	}
	activeUser := fromGuard.User(ctx)
	if activeUser == nil || activeUser.AuthIdentifier() != fromID {
		return ErrUnauthenticated
	}

	// Block self-impersonation on the same guard.
	if fromID == toID && currentGuardName == guardName {
		return ErrSelfImpersonation
	}

	// Enforce both policy hooks on every take.
	if !m.policy.allowImpersonator(ctx, from) {
		return ErrCannotImpersonate
	}
	if !m.policy.allowTarget(ctx, to) {
		return ErrCannotBeImpersonated
	}

	// Resolve target guard before mutating any state.
	toGuard, err := m.guards.Guard(guardName)
	if err != nil {
		return err
	}
	if toGuard == nil {
		return &GuardError{Kind: ErrMissingUserProvider, Guard: guardName}
	}

	// Regenerate session ID and CSRF token before switching identities.
	if err := m.session.Regenerate(); err != nil {
		return fmt.Errorf("%w: %v", ErrSessionRegenerate, err)
	}

	// Save any matching remember-me cookie before switching guards.
	savedCookie, hasRemember := m.findRememberCookie()

	// Switch authentication quietly without rotating remember tokens.
	if err := fromGuard.QuietLogout(ctx); err != nil {
		return err
	}
	if err := toGuard.QuietLogin(ctx, to); err != nil {
		// Best-effort rollback to keep session consistent if QuietLogin fails.
		_ = fromGuard.QuietLogin(ctx, from)
		m.Clear()
		return err
	}

	// Persist impersonation session keys only after auth switch succeeded.
	m.session.Put(m.config.SessionKey, fromID)
	m.session.Put(m.config.SessionGuard, currentGuardName)
	m.session.Put(m.config.SessionGuardUsing, guardName)
	if digest, ok := userCredentialDigest(from); ok {
		m.session.Put(actorCredentialSessionKey, digest)
	} else {
		m.session.Forget(actorCredentialSessionKey)
	}

	if hasRemember {
		m.session.Put(m.config.RememberPrefix, RememberCookie{
			Name:  savedCookie.Name,
			Value: savedCookie.Value,
		})
		if m.cookies != nil {
			m.cookies.ForgetCookie(savedCookie.Name)
		}
	} else {
		// Prevent any stale saved remember cookie from being restored on Leave.
		m.session.Forget(m.config.RememberPrefix)
	}

	// Synchronize password-hash session keys so the impersonator's hash is not
	// left on the impersonated session and the target's hash is recorded.
	m.syncPasswordHashOnSwitch(currentGuardName, guardName, to)

	if m.events != nil {
		if err := m.events.DispatchTake(ctx, TakeEvent{
			Impersonator:      from,
			Impersonated:      to,
			ImpersonatorGuard: currentGuardName,
			ImpersonatedGuard: guardName,
		}); err != nil {
			return err
		}
	}

	return nil
}

// TakeByID resolves targetID on guardName and delegates to [Manager.Take].
func (m *Manager) TakeByID(ctx context.Context, from User, targetID, guardName string) error {
	if from == nil {
		return ErrUnauthenticated
	}
	if guardName == "" {
		guardName = m.config.DefaultImpersonatorGuard
	}
	if err := ValidateGuardName(guardName); err != nil {
		return err
	}
	if err := ValidateUserID(targetID); err != nil {
		return err
	}

	// Fail fast on self/nested/actor policy before querying target user.
	if m.HasAnyImpersonationState() {
		return ErrAlreadyImpersonating
	}
	currentGuardName := m.CurrentAuthGuardName(ctx)
	if currentGuardName == "" {
		return ErrUnauthenticated
	}
	fromID := from.AuthIdentifier()
	if err := ValidateUserID(fromID); err != nil {
		return fmt.Errorf("%w: %v", ErrUnauthenticated, err)
	}
	if fromID == targetID && currentGuardName == guardName {
		return ErrSelfImpersonation
	}
	if !m.policy.allowImpersonator(ctx, from) {
		return ErrCannotImpersonate
	}

	target, err := m.FindUserByID(ctx, targetID, guardName)
	if err != nil {
		return err
	}
	return m.Take(ctx, from, target, guardName)
}

// Leave ends the active impersonation and restores strictly the original
// impersonator recorded in server-side session state.
//
// Leave accepts no target user or guard parameters so callers cannot switch to
// an arbitrary user. If session state is missing/corrupt or the original
// impersonator can no longer be found, Leave fails closed by clearing
// impersonation state, logging out the active guard, and regenerating the
// session.
//
// Corresponds to PHP's ImpersonateManager::leave().
func (m *Manager) Leave(ctx context.Context) error {
	if !m.HasAnyImpersonationState() {
		return ErrNotImpersonating
	}

	impersonatorID, okID := m.ImpersonatorID()
	impersonatorGuardName, okOrigGuard := m.ImpersonatorGuardName()
	usingGuardName, okUsingGuard := m.ImpersonatorGuardUsingName()

	if !okID || !okOrigGuard || !okUsingGuard ||
		ValidateUserID(impersonatorID) != nil ||
		ValidateGuardName(impersonatorGuardName) != nil ||
		ValidateGuardName(usingGuardName) != nil {
		m.failClosedCleanup(ctx, usingGuardName)
		return ErrCorruptState
	}

	origGuard, err := m.guards.Guard(impersonatorGuardName)
	if err != nil || origGuard == nil {
		m.failClosedCleanup(ctx, usingGuardName)
		if err != nil {
			return err
		}
		return &GuardError{Kind: ErrMissingUserProvider, Guard: impersonatorGuardName}
	}

	activeGuard, err := m.guards.Guard(usingGuardName)
	if err != nil || activeGuard == nil {
		m.failClosedCleanup(ctx, usingGuardName)
		if err != nil {
			return err
		}
		return &GuardError{Kind: ErrMissingUserProvider, Guard: usingGuardName}
	}

	impersonated := activeGuard.User(ctx)

	impersonator, err := origGuard.FindUserByID(ctx, impersonatorID)
	if err != nil || impersonator == nil {
		m.failClosedCleanup(ctx, usingGuardName)
		if err != nil && !errors.Is(err, ErrUserNotFound) {
			return err
		}
		return ErrUserNotFound
	}

	// Verify the impersonator's credentials did not change while impersonating.
	if expectedDigest, hasDigest := m.sessionString(actorCredentialSessionKey); hasDigest && expectedDigest != "" {
		currentDigest, ok := userCredentialDigest(impersonator)
		if !ok || subtle.ConstantTimeCompare([]byte(expectedDigest), []byte(currentDigest)) != 1 {
			m.failClosedCleanup(ctx, usingGuardName)
			return ErrCredentialChanged
		}
	}

	// Regenerate session ID and CSRF token before restoring original identity.
	if err := m.session.Regenerate(); err != nil {
		return fmt.Errorf("%w: %v", ErrSessionRegenerate, err)
	}

	if err := activeGuard.QuietLogout(ctx); err != nil {
		return err
	}
	if err := origGuard.QuietLogin(ctx, impersonator); err != nil {
		// Active guard is already logged out; clear impersonation keys to fail closed.
		m.Clear()
		return err
	}

	// Synchronize password-hash session keys back to the impersonator.
	m.syncPasswordHashOnSwitch(usingGuardName, impersonatorGuardName, impersonator)

	// Restore any saved remember-me cookie and remove it from session.
	m.restoreRememberCookie()

	// Clear impersonation session state (keeping LeaveRedirectToSessionKey intact
	// until the controller reads it, or clearing it via Clear on login/logout).
	m.clearImpersonationKeys()

	if m.events != nil {
		if err := m.events.DispatchLeave(ctx, LeaveEvent{
			Impersonator:      impersonator,
			Impersonated:      impersonated,
			ImpersonatorGuard: impersonatorGuardName,
			ImpersonatedGuard: usingGuardName,
		}); err != nil {
			return err
		}
	}

	return nil
}

// Clear removes all impersonation state from the session, including any saved
// remember-me cookie and leave-redirect override. Call Clear on real login and
// logout transitions. Corresponds to PHP's ImpersonateManager::clear().
func (m *Manager) Clear() {
	if m == nil || m.session == nil {
		return
	}
	m.session.Forget(
		m.config.SessionKey,
		m.config.SessionGuard,
		m.config.SessionGuardUsing,
		m.config.RememberPrefix,
		actorCredentialSessionKey,
		LeaveRedirectToSessionKey,
	)
}

func (m *Manager) clearImpersonationKeys() {
	m.session.Forget(
		m.config.SessionKey,
		m.config.SessionGuard,
		m.config.SessionGuardUsing,
		m.config.RememberPrefix,
		actorCredentialSessionKey,
	)
}

// failClosedCleanup logs out the active guard (if resolvable), clears all
// impersonation keys, and regenerates the session when Leave detects corrupt
// session state or a deleted impersonator account.
func (m *Manager) failClosedCleanup(ctx context.Context, usingGuardName string) {
	if ValidateGuardName(usingGuardName) == nil {
		if g, err := m.guards.Guard(usingGuardName); err == nil && g != nil {
			_ = g.QuietLogout(ctx)
		}
		if key := m.config.PasswordHashKey(usingGuardName); key != "" {
			m.session.Forget(key)
		}
	} else if cur := m.CurrentAuthGuardName(ctx); cur != "" {
		if g, err := m.guards.Guard(cur); err == nil && g != nil {
			_ = g.QuietLogout(ctx)
		}
		if key := m.config.PasswordHashKey(cur); key != "" {
			m.session.Forget(key)
		}
	}
	m.Clear()
	_ = m.session.Regenerate()
}

// TakeRedirectTo resolves the redirect target after a successful Take.
// Corresponds to PHP's ImpersonateManager::getTakeRedirectTo().
func (m *Manager) TakeRedirectTo(routeLookup func(name string) (string, bool), sameOriginHost string) (location string, isBack bool, err error) {
	return ResolveRedirectTarget(m.config.TakeRedirectTo, routeLookup, sameOriginHost)
}

// LeaveRedirectTo resolves the redirect target after a successful Leave,
// honoring and consuming the one-shot session key
// "laravel-impersonate:leave_redirect_to" when present.
// Corresponds to PHP's ImpersonateManager::getLeaveRedirectTo().
func (m *Manager) LeaveRedirectTo(routeLookup func(name string) (string, bool), sameOriginHost string) (location string, isBack bool, err error) {
	target := m.config.LeaveRedirectTo
	if override, ok := m.sessionString(LeaveRedirectToSessionKey); ok && override != "" {
		m.session.Forget(LeaveRedirectToSessionKey)
		target = override
	}
	return ResolveRedirectTarget(target, routeLookup, sameOriginHost)
}

// CanImpersonate reports whether the user authenticated on guardName (or the
// current authenticated guard when empty) is authorized to impersonate.
// Corresponds to PHP's can_impersonate($guard) helper.
func (m *Manager) CanImpersonate(ctx context.Context, guardName string) bool {
	guard, _ := m.resolveCheckGuard(ctx, guardName)
	if guard == nil || !guard.Check(ctx) {
		return false
	}
	return m.policy.allowImpersonator(ctx, guard.User(ctx))
}

// CanBeImpersonated reports whether target can be impersonated by the user
// currently authenticated on guardName (or the current authenticated guard when
// empty). Returns false for guests, for self-impersonation, or when
// CanBeImpersonated returns false.
// Corresponds to PHP's can_be_impersonated($user, $guard) helper.
func (m *Manager) CanBeImpersonated(ctx context.Context, target User, guardName string) bool {
	if target == nil {
		return false
	}
	guard, resolvedName := m.resolveCheckGuard(ctx, guardName)
	if guard == nil || !guard.Check(ctx) {
		return false
	}
	current := guard.User(ctx)
	if current == nil {
		return false
	}
	targetID := target.AuthIdentifier()
	if targetID == "" || (current.AuthIdentifier() == targetID && resolvedName != "") {
		return false
	}
	return m.policy.allowTarget(ctx, target)
}

// IsImpersonatingOnGuard reports whether a user is authenticated on guardName
// (or the current authenticated guard when empty) and impersonation is active.
// Corresponds to PHP's is_impersonating($guard) helper.
func (m *Manager) IsImpersonatingOnGuard(ctx context.Context, guardName string) bool {
	guard, _ := m.resolveCheckGuard(ctx, guardName)
	if guard == nil || !guard.Check(ctx) {
		return false
	}
	return m.IsImpersonating()
}

func (m *Manager) resolveCheckGuard(ctx context.Context, guardName string) (Guard, string) {
	if guardName == "" {
		guardName = m.CurrentAuthGuardName(ctx)
	}
	if guardName == "" || ValidateGuardName(guardName) != nil {
		return nil, ""
	}
	g, err := m.guards.Guard(guardName)
	if err != nil || g == nil {
		return nil, ""
	}
	return g, guardName
}

func (m *Manager) sessionString(key string) (string, bool) {
	raw, ok := m.session.Get(key)
	if !ok || raw == nil {
		return "", false
	}
	s, ok := raw.(string)
	return s, ok
}

func (m *Manager) findRememberCookie() (RememberCookie, bool) {
	if m.cookies == nil {
		return RememberCookie{}, false
	}
	all := m.cookies.RequestCookies()
	if len(all) == 0 {
		return RememberCookie{}, false
	}
	prefix := m.config.RememberPrefix
	// Prefer exact match first (e.g. "remember_web" in go.laravel.com).
	if val, ok := all[prefix]; ok && val != "" {
		return RememberCookie{Name: prefix, Value: val}, true
	}
	// Otherwise match deterministic first cookie with the configured prefix
	// (e.g. "remember_web_<sha1>" in Laravel PHP). Prefix match prevents
	// unrelated cookies containing the substring from being captured.
	names := make([]string, 0, len(all))
	for name := range all {
		if strings.HasPrefix(name, prefix) && all[name] != "" {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return RememberCookie{}, false
	}
	sort.Strings(names)
	name := names[0]
	return RememberCookie{Name: name, Value: all[name]}, true
}

func (m *Manager) restoreRememberCookie() {
	raw, ok := m.session.Get(m.config.RememberPrefix)
	if !ok || raw == nil {
		return
	}
	m.session.Forget(m.config.RememberPrefix)

	var saved RememberCookie
	switch v := raw.(type) {
	case RememberCookie:
		saved = v
	case *RememberCookie:
		if v != nil {
			saved = *v
		}
	case map[string]any:
		name, _ := v["name"].(string)
		val, _ := v["value"].(string)
		saved = RememberCookie{Name: name, Value: val}
	case []string:
		if len(v) == 2 {
			saved = RememberCookie{Name: v[0], Value: v[1]}
		}
	case []any:
		if len(v) == 2 {
			name, _ := v[0].(string)
			val, _ := v[1].(string)
			saved = RememberCookie{Name: name, Value: val}
		}
	}

	if saved.Name == "" || saved.Value == "" || !strings.HasPrefix(saved.Name, m.config.RememberPrefix) {
		return
	}
	if m.cookies != nil {
		m.cookies.QueueCookie(saved.Name, saved.Value)
	}
}

func (m *Manager) syncPasswordHashOnSwitch(fromGuard, toGuard string, nextUser User) {
	fromKey := m.config.PasswordHashKey(fromGuard)
	toKey := m.config.PasswordHashKey(toGuard)
	if fromKey != "" && fromKey != toKey {
		m.session.Forget(fromKey)
	}
	if toKey == "" {
		return
	}
	if hash := userPasswordHash(nextUser); hash != "" {
		m.session.Put(toKey, hash)
		return
	}
	m.session.Forget(toKey)
}

func userPasswordHash(u User) string {
	if u == nil {
		return ""
	}
	if p, ok := u.(PasswordHashProvider); ok {
		return p.AuthPasswordHash()
	}
	if p, ok := u.(interface{ AuthPassword() string }); ok {
		return p.AuthPassword()
	}
	return ""
}

func userCredentialDigest(u User) (string, bool) {
	hash := userPasswordHash(u)
	if hash == "" {
		return "", false
	}
	sum := sha256.Sum256([]byte(hash))
	return hex.EncodeToString(sum[:]), true
}
