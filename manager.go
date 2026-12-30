package impersonate

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
)

const passwordlessCredentialMarker = "passwordless"

// Option configures a [Manager] constructed with [NewManager].
type Option func(*Manager)

// WithPolicy sets explicit authorization callbacks on the [Manager].
func WithPolicy(policy Policy) Option {
	return func(m *Manager) {
		m.policy = policy
	}
}

// WithCookieJar attaches a [CookieJar] so the impersonator's remember-me
// cookies are saved in the session on Take, expired during impersonation, and
// restored on Leave.
func WithCookieJar(jar CookieJar) Option {
	return func(m *Manager) {
		m.cookies = jar
	}
}

// WithCookieSealer attaches a [CookieSealer] to encrypt saved remember-me
// cookie values before writing them to session storage.
func WithCookieSealer(sealer CookieSealer) Option {
	return func(m *Manager) {
		m.sealer = sealer
	}
}

// WithGrantStore attaches a server-side [GrantStore] that serializes
// concurrent Take/Leave transitions and prevents replay of consumed grants.
func WithGrantStore(store GrantStore) Option {
	return func(m *Manager) {
		m.grants = store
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
// enforcement of both policy hooks against guard/provider-loaded users,
// self/nested impersonation denial, session regeneration on Take and Leave,
// target & session binding, credential-change verification, remember-me
// isolation, and password-hash session key synchronization.
type Manager struct {
	config  Config
	session Session
	guards  GuardRegistry
	policy  Policy
	cookies CookieJar
	sealer  CookieSealer
	grants  GrantStore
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
	if err := cfg.ValidateForGuards(guards.GuardNames()...); err != nil {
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

// Config returns an isolated copy of the manager's validated configuration.
func (m *Manager) Config() Config {
	return m.config.Clone()
}

// IsQuarantined reports whether the session was quarantined because a
// fail-closed cleanup or rollback could not confirm that the target guard was
// logged out and the session rotated.
func (m *Manager) IsQuarantined() bool {
	return m.sessionExists(quarantinedSessionKey)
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
	if u.AuthIdentifier() != id {
		return nil, ErrCorruptState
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

// HasAnyImpersonationState reports whether any impersonation session key
// exists in the session (including present-but-nil markers, saved credentials,
// remember cookies, grant tokens, or quarantine markers).
func (m *Manager) HasAnyImpersonationState() bool {
	if m == nil || m.session == nil {
		return false
	}
	exister, hasExists := m.session.(SessionExister)
	for _, key := range m.config.AllSessionKeys() {
		if hasExists {
			if exister.Exists(key) {
				return true
			}
		} else {
			if _, ok := m.session.Get(key); ok || m.session.Has(key) {
				return true
			}
		}
	}
	return false
}

// ImpersonatorID returns the original impersonator's identifier from the session.
// Corresponds to PHP's ImpersonateManager::getImpersonatorId().
func (m *Manager) ImpersonatorID() (string, bool) {
	if bound, ok := m.sessionString(sessionIDBindingKey); ok && bound != m.currentSessionID() {
		return "", false
	}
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

func (m *Manager) authenticatedGuards(ctx context.Context) []string {
	var active []string
	for _, name := range m.guards.GuardNames() {
		g, err := m.guards.Guard(name)
		if err != nil || g == nil {
			continue
		}
		if g.Check(ctx) {
			active = append(active, name)
		}
	}
	return active
}

// Take starts impersonating to as from on guardName (defaulting to
// [Config.DefaultImpersonatorGuard]).
//
// Security invariants enforced unconditionally on every call:
//   - Exactly one guard must be authenticated ([ErrUnauthenticated] or
//     [ErrMultipleGuardsAuthenticated]); the actor is loaded from the active
//     guard (and verified against from.AuthIdentifier()), and the target is
//     loaded fresh from the target guard's provider so stale or fabricated
//     caller structs cannot alter policy decisions.
//   - Nested impersonation (including any partial/quarantined state) is
//     rejected ([ErrAlreadyImpersonating]).
//   - Self-impersonation on the same guard is rejected ([ErrSelfImpersonation]).
//   - Both CanImpersonate (on the guard-loaded actor) and CanBeImpersonated
//     (on the provider-loaded target) must allow the transition.
//   - A credential version is required for the actor unless
//     [Config.AllowPasswordlessActors] is explicitly enabled.
//   - Session ID and CSRF token are regenerated ([Session.Regenerate]).
//   - All matching remember-me cookies are saved (sealed when a [CookieSealer]
//     is configured) and expired from the browser during impersonation.
//   - Restoration is bound to the target ID, guard, session ID, actor
//     credential digest, and optional server-side single-use [GrantStore].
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
	return m.takeByID(ctx, fromID, toID, guardName)
}

// TakeByID resolves targetID on guardName and begins impersonating them for
// the currently authenticated actor (whose ID must match from.AuthIdentifier()).
func (m *Manager) TakeByID(ctx context.Context, from User, targetID, guardName string) error {
	if from == nil {
		return ErrUnauthenticated
	}
	fromID := from.AuthIdentifier()
	if err := ValidateUserID(fromID); err != nil {
		return fmt.Errorf("%w: %v", ErrUnauthenticated, err)
	}
	if err := ValidateUserID(targetID); err != nil {
		return err
	}
	return m.takeByID(ctx, fromID, targetID, guardName)
}

func (m *Manager) takeByID(ctx context.Context, fromID, targetID, guardName string) error {
	if guardName == "" {
		guardName = m.config.DefaultImpersonatorGuard
	}
	if err := ValidateGuardName(guardName); err != nil {
		return err
	}

	// Block nested impersonation (including any partial/corrupt/quarantined state).
	if m.HasAnyImpersonationState() {
		return ErrAlreadyImpersonating
	}

	// Require an unambiguous single authenticated guard.
	activeGuards := m.authenticatedGuards(ctx)
	if len(activeGuards) == 0 {
		return ErrUnauthenticated
	}
	if len(activeGuards) > 1 {
		return ErrMultipleGuardsAuthenticated
	}
	currentGuardName := activeGuards[0]

	fromGuard, err := m.guards.Guard(currentGuardName)
	if err != nil {
		return err
	}
	if fromGuard == nil {
		return &GuardError{Kind: ErrMissingUserProvider, Guard: currentGuardName}
	}

	// Authoritative actor MUST come from the active guard's provider (never
	// silently falling back to a stale guard snapshot when the provider rejects,
	// deletes, or returns a mismatched actor).
	guardUser := fromGuard.User(ctx)
	if guardUser == nil || guardUser.AuthIdentifier() != fromID {
		return ErrUnauthenticated
	}
	actor, loadErr := fromGuard.FindUserByID(ctx, fromID)
	if loadErr != nil {
		if errors.Is(loadErr, ErrUserNotFound) {
			return ErrUnauthenticated
		}
		return loadErr
	}
	if actor == nil {
		return ErrUnauthenticated
	}
	if actor.AuthIdentifier() != fromID {
		return ErrCorruptState
	}

	// Block self-impersonation on the same guard.
	if fromID == targetID && currentGuardName == guardName {
		return ErrSelfImpersonation
	}

	// Enforce actor policy on the authoritative actor before querying target.
	if !m.policy.allowImpersonator(ctx, actor) {
		return ErrCannotImpersonate
	}

	// Resolve target guard and load authoritative target from provider.
	toGuard, err := m.guards.Guard(guardName)
	if err != nil {
		return err
	}
	if toGuard == nil {
		return &GuardError{Kind: ErrMissingUserProvider, Guard: guardName}
	}
	target, err := toGuard.FindUserByID(ctx, targetID)
	if err != nil {
		if errors.Is(err, ErrUserNotFound) {
			return ErrUserNotFound
		}
		return err
	}
	if target == nil {
		return ErrUserNotFound
	}
	if target.AuthIdentifier() != targetID {
		return ErrCorruptState
	}

	// Enforce target policy on the authoritative provider-loaded target.
	if !m.policy.allowTarget(ctx, target) {
		return ErrCannotBeImpersonated
	}

	// Capture actor credential digest (fail closed unless passwordless actors are opted in).
	actorDigest, hasCred := userCredentialDigest(actor)
	if !hasCred {
		if !m.config.AllowPasswordlessActors {
			return ErrMissingCredential
		}
		actorDigest = passwordlessCredentialMarker
	}

	// Collect all matching remember-me cookies BEFORE mutating auth state.
	savedCookies := m.findRememberCookies()
	if len(savedCookies) > 0 {
		if m.cookies == nil {
			return ErrNoCookieQueue
		}
		if checker, ok := m.cookies.(CookieQueueChecker); ok && !checker.HasCookieQueue() {
			return ErrNoCookieQueue
		}
		if m.sealer == nil && m.config.RequireSealedRememberCookies {
			return ErrRememberSealRequired
		}
	}
	var sealedCookies []RememberCookie
	if len(savedCookies) > 0 {
		sealedCookies = make([]RememberCookie, len(savedCookies))
		for i, rc := range savedCookies {
			val := rc.Value
			if m.sealer != nil {
				var sealErr error
				val, sealErr = m.sealer.Seal(val)
				if sealErr != nil {
					return sealErr
				}
			}
			sealedCookies[i] = RememberCookie{Name: rc.Name, Value: val}
		}
	}

	// Serialize concurrent Takes on the same pre-take session ID when a GrantStore is active.
	preSessionID := m.currentSessionID()
	var grantToken string
	if m.grants != nil {
		if preSessionID == "" {
			return ErrCorruptState
		}
		claimed, claimErr := m.grants.ClaimSourceSession(ctx, preSessionID)
		if claimErr != nil {
			return claimErr
		}
		if !claimed {
			return ErrAlreadyImpersonating
		}
		var tokErr error
		grantToken, tokErr = newGrantToken()
		if tokErr != nil {
			_ = m.grants.ReleaseSourceSession(ctx, preSessionID)
			return tokErr
		}
	}
	releaseClaim := func() {
		if m.grants != nil {
			_ = m.grants.ReleaseSourceSession(ctx, preSessionID)
		}
	}

	// Regenerate session ID and CSRF token before switching identities.
	if err := m.session.Regenerate(); err != nil {
		releaseClaim()
		return fmt.Errorf("%w: %v", ErrSessionRegenerate, err)
	}

	// Switch authentication quietly without rotating remember tokens.
	if err := fromGuard.QuietLogout(ctx); err != nil {
		releaseClaim()
		return err
	}
	if err := toGuard.QuietLogin(ctx, target); err != nil {
		releaseClaim()
		if !m.rollbackFailedTake(ctx, currentGuardName, guardName, fromGuard, toGuard, actor, fromID) {
			return fmt.Errorf("%v (rollback incomplete; session quarantined)", err)
		}
		return err
	}

	postSessionID := m.currentSessionID()

	// Create server-side single-use grant before finalizing session markers.
	if m.grants != nil {
		if postSessionID == "" {
			releaseClaim()
			m.rollbackFailedTake(ctx, currentGuardName, guardName, fromGuard, toGuard, actor, fromID)
			return ErrCorruptState
		}
		grant := Grant{
			Token:             grantToken,
			SourceSessionID:   preSessionID,
			SessionID:         postSessionID,
			ImpersonatorID:    fromID,
			ImpersonatorGuard: currentGuardName,
			TargetID:          targetID,
			TargetGuard:       guardName,
			ActorCredDigest:   actorDigest,
		}
		if err := m.grants.Create(ctx, grant); err != nil {
			releaseClaim()
			if !m.rollbackFailedTake(ctx, currentGuardName, guardName, fromGuard, toGuard, actor, fromID) {
				return fmt.Errorf("%v (rollback incomplete; session quarantined)", err)
			}
			return err
		}
		m.session.Put(grantTokenSessionKey, grantToken)
	}

	// Persist impersonation session keys only after auth switch succeeded.
	m.session.Put(m.config.SessionKey, fromID)
	m.session.Put(m.config.SessionGuard, currentGuardName)
	m.session.Put(m.config.SessionGuardUsing, guardName)
	m.session.Put(actorCredentialSessionKey, actorDigest)
	m.session.Put(targetIDSessionKey, targetID)
	if postSessionID != "" {
		m.session.Put(sessionIDBindingKey, postSessionID)
	} else {
		m.session.Forget(sessionIDBindingKey)
	}

	if len(sealedCookies) > 0 {
		m.session.Put(m.config.RememberPrefix, sealedCookies)
		for _, rc := range savedCookies {
			m.cookies.ForgetCookie(rc.Name)
		}
	} else {
		m.session.Forget(m.config.RememberPrefix)
	}

	// Synchronize password-hash session keys so the impersonator's hash is not
	// left on the impersonated session and the target's hash is recorded.
	m.syncPasswordHashOnSwitch(currentGuardName, guardName, target)

	if m.events != nil {
		if err := m.events.DispatchTake(ctx, TakeEvent{
			Impersonator:      actor,
			Impersonated:      target,
			ImpersonatorGuard: currentGuardName,
			ImpersonatedGuard: guardName,
		}); err != nil {
			return &EventDispatchError{
				Event:     "TakeImpersonation",
				Committed: true,
				Cause:     err,
			}
		}
	}

	return nil
}

// Leave ends the active impersonation and restores strictly the original
// impersonator recorded in server-side session state.
//
// Leave accepts no target user or guard parameters so callers cannot switch to
// an arbitrary user. It verifies:
//   - The session is actively impersonating with intact, well-typed markers.
//   - If a [GrantStore] is configured, the single-use grant is atomically
//     consumed and matches every recorded session field.
//   - The active session ID (when supported by the session backend) and active
//     target user ID on the impersonation guard match the transition created by
//     Take (blocking restoration after an out-of-band login).
//   - The reloaded impersonator exists, matches the stored ID, and still holds
//     the same credential version (constant-time comparison).
//
// Any failure triggers fail-closed cleanup (invalidating the session or
// retaining quarantine markers if logout cannot be confirmed).
//
// Corresponds to PHP's ImpersonateManager::leave().
func (m *Manager) Leave(ctx context.Context) error {
	if !m.HasAnyImpersonationState() {
		return ErrNotImpersonating
	}

	impersonatorID, okID := m.ImpersonatorID()
	impersonatorGuardName, okOrigGuard := m.ImpersonatorGuardName()
	usingGuardName, okUsingGuard := m.ImpersonatorGuardUsingName()
	expectedDigest, okDigest := m.sessionString(actorCredentialSessionKey)
	expectedTargetID, okTarget := m.sessionString(targetIDSessionKey)
	expectedSessionID, _ := m.sessionString(sessionIDBindingKey)
	grantToken, _ := m.sessionString(grantTokenSessionKey)

	if m.sessionExists(quarantinedSessionKey) ||
		!okID || !okOrigGuard || !okUsingGuard || !okDigest || !okTarget ||
		expectedDigest == "" ||
		ValidateUserID(impersonatorID) != nil ||
		ValidateUserID(expectedTargetID) != nil ||
		ValidateGuardName(impersonatorGuardName) != nil ||
		ValidateGuardName(usingGuardName) != nil {
		m.failClosedCleanup(ctx, usingGuardName, grantToken)
		return ErrCorruptState
	}

	// Verify session ID continuity (detects out-of-band login that regenerated
	// the session). Never silently skip when either a bound session ID or a
	// GrantStore is present.
	currentSessID := m.currentSessionID()
	if expectedSessionID != "" || m.grants != nil || currentSessID != "" {
		if currentSessID == "" || expectedSessionID == "" || subtle.ConstantTimeCompare([]byte(expectedSessionID), []byte(currentSessID)) != 1 {
			m.failClosedCleanup(ctx, usingGuardName, grantToken)
			return ErrCorruptState
		}
	}

	// Atomically consume server-side single-use grant if GrantStore is configured.
	if m.grants != nil {
		if grantToken == "" {
			m.failClosedCleanup(ctx, usingGuardName, "")
			return ErrCorruptState
		}
		grant, ok, err := m.grants.Consume(ctx, grantToken)
		if err != nil {
			m.failClosedCleanup(ctx, usingGuardName, grantToken)
			return err
		}
		if !ok ||
			grant.ImpersonatorID != impersonatorID ||
			grant.ImpersonatorGuard != impersonatorGuardName ||
			grant.TargetID != expectedTargetID ||
			grant.TargetGuard != usingGuardName ||
			grant.SessionID == "" ||
			subtle.ConstantTimeCompare([]byte(grant.ActorCredDigest), []byte(expectedDigest)) != 1 ||
			subtle.ConstantTimeCompare([]byte(grant.SessionID), []byte(currentSessID)) != 1 {
			m.failClosedCleanup(ctx, usingGuardName, grantToken)
			return ErrCorruptState
		}
	}

	origGuard, err := m.guards.Guard(impersonatorGuardName)
	if err != nil || origGuard == nil {
		m.failClosedCleanup(ctx, usingGuardName, grantToken)
		if err != nil {
			return err
		}
		return &GuardError{Kind: ErrMissingUserProvider, Guard: impersonatorGuardName}
	}

	activeGuard, err := m.guards.Guard(usingGuardName)
	if err != nil || activeGuard == nil {
		m.failClosedCleanup(ctx, usingGuardName, grantToken)
		if err != nil {
			return err
		}
		return &GuardError{Kind: ErrMissingUserProvider, Guard: usingGuardName}
	}

	// Ensure no other guard is logged in and the active user matches the impersonated target.
	activeGuards := m.authenticatedGuards(ctx)
	if len(activeGuards) != 1 || activeGuards[0] != usingGuardName {
		m.failClosedCleanup(ctx, usingGuardName, grantToken)
		return ErrCorruptState
	}
	impersonated := activeGuard.User(ctx)
	if impersonated == nil || impersonated.AuthIdentifier() != expectedTargetID {
		m.failClosedCleanup(ctx, usingGuardName, grantToken)
		return ErrCorruptState
	}

	impersonator, err := origGuard.FindUserByID(ctx, impersonatorID)
	if err != nil || impersonator == nil {
		m.failClosedCleanup(ctx, usingGuardName, grantToken)
		if err != nil && !errors.Is(err, ErrUserNotFound) {
			return err
		}
		return ErrUserNotFound
	}
	if impersonator.AuthIdentifier() != impersonatorID {
		m.failClosedCleanup(ctx, usingGuardName, grantToken)
		return ErrCorruptState
	}

	// Mandatory credential verification: never skipped on missing/empty digest.
	if expectedDigest == passwordlessCredentialMarker {
		if !m.config.AllowPasswordlessActors {
			m.failClosedCleanup(ctx, usingGuardName, grantToken)
			return ErrCredentialChanged
		}
		if _, hasCred := userCredentialDigest(impersonator); hasCred {
			m.failClosedCleanup(ctx, usingGuardName, grantToken)
			return ErrCredentialChanged
		}
	} else {
		currentDigest, ok := userCredentialDigest(impersonator)
		if !ok || subtle.ConstantTimeCompare([]byte(expectedDigest), []byte(currentDigest)) != 1 {
			m.failClosedCleanup(ctx, usingGuardName, grantToken)
			return ErrCredentialChanged
		}
	}

	// Regenerate session ID and CSRF token before restoring original identity.
	if err := m.session.Regenerate(); err != nil {
		return fmt.Errorf("%w: %v", ErrSessionRegenerate, err)
	}

	if err := activeGuard.QuietLogout(ctx); err != nil {
		// Target logout failed: quarantine session so ProtectFromImpersonation stays active.
		m.quarantineOrInvalidate(ctx, usingGuardName, impersonatorGuardName)
		return err
	}
	if err := origGuard.QuietLogin(ctx, impersonator); err != nil {
		// Active guard logged out but restore failed: fail closed completely.
		m.failClosedCleanup(ctx, usingGuardName, grantToken)
		return err
	}

	// Synchronize password-hash session keys back to the impersonator.
	m.syncPasswordHashOnSwitch(usingGuardName, impersonatorGuardName, impersonator)

	// Restore any saved remember-me cookies and remove them from session.
	m.restoreRememberCookies()

	// Clear impersonation session state (keeping LeaveRedirectToSessionKey intact
	// until LeaveRedirectTo consumes it).
	m.clearImpersonationKeys()

	if m.events != nil {
		if err := m.events.DispatchLeave(ctx, LeaveEvent{
			Impersonator:      impersonator,
			Impersonated:      impersonated,
			ImpersonatorGuard: impersonatorGuardName,
			ImpersonatedGuard: usingGuardName,
		}); err != nil {
			return &EventDispatchError{
				Event:     "LeaveImpersonation",
				Committed: true,
				Cause:     err,
			}
		}
	}

	return nil
}

// Clear removes all impersonation state from the session, revokes any active
// server-side grant, and forgets any saved remember-me cookies and
// leave-redirect overrides. Call Clear on real login and logout transitions.
// Corresponds to PHP's ImpersonateManager::clear().
func (m *Manager) Clear() {
	if m == nil || m.session == nil {
		return
	}
	if m.grants != nil {
		if tok, ok := m.sessionString(grantTokenSessionKey); ok && tok != "" {
			_ = m.grants.Delete(context.Background(), tok)
		}
	}
	m.clearAllSessionKeys()
}

func (m *Manager) clearAllSessionKeys() {
	keys := append(m.config.AllSessionKeys(), LeaveRedirectToSessionKey)
	m.session.Forget(keys...)
}

func (m *Manager) clearImpersonationKeys() {
	m.session.Forget(m.config.AllSessionKeys()...)
}

// rollbackFailedTake attempts to undo a partially applied Take transition. It
// logs out toGuard (even if toGuard.QuietLogin returned an error after mutating
// state), restores actor on fromGuard, and verifies that actor on fromGuardName
// is the sole authenticated principal. If ANY step or post-condition fails, it
// retains quarantine via quarantineOrInvalidate so ProtectFromImpersonation
// stays engaged rather than leaving a target authenticated without markers.
func (m *Manager) rollbackFailedTake(ctx context.Context, fromGuardName, toGuardName string, fromGuard, toGuard Guard, actor User, actorID string) bool {
	logoutErr := toGuard.QuietLogout(ctx)
	rbErr := fromGuard.QuietLogin(ctx, actor)
	if logoutErr != nil || rbErr != nil {
		m.quarantineOrInvalidate(ctx, fromGuardName, toGuardName)
		return false
	}
	active := m.authenticatedGuards(ctx)
	if len(active) != 1 || active[0] != fromGuardName {
		m.quarantineOrInvalidate(ctx, fromGuardName, toGuardName)
		return false
	}
	u := fromGuard.User(ctx)
	if u == nil || u.AuthIdentifier() != actorID {
		m.quarantineOrInvalidate(ctx, fromGuardName, toGuardName)
		return false
	}
	m.clearAllSessionKeys()
	return true
}

// failClosedCleanup revokes any server-side grant, attempts to log out every
// authenticated guard (including usingGuardName), and invalidates the session.
// If the session cannot be invalidated and any guard logout or regeneration
// fails, impersonation protection markers are retained (plus a quarantine
// marker) so ProtectFromImpersonation remains enforced.
func (m *Manager) failClosedCleanup(ctx context.Context, usingGuardName, grantToken string) {
	if m.grants != nil && grantToken != "" {
		_ = m.grants.Delete(ctx, grantToken)
	}

	allLoggedOut := true
	seen := map[string]bool{}
	logoutGuard := func(name string) {
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		g, err := m.guards.Guard(name)
		if err != nil || g == nil {
			allLoggedOut = false
			return
		}
		if err := g.QuietLogout(ctx); err != nil {
			allLoggedOut = false
		}
		if key := m.config.PasswordHashKey(name); key != "" {
			m.session.Forget(key)
		}
	}

	if ValidateGuardName(usingGuardName) == nil {
		logoutGuard(usingGuardName)
	}
	for _, name := range m.authenticatedGuards(ctx) {
		logoutGuard(name)
	}
	for _, name := range m.guards.GuardNames() {
		if key := m.config.PasswordHashKey(name); key != "" {
			m.session.Forget(key)
		}
	}

	if inv, ok := m.session.(SessionInvalidator); ok {
		if err := inv.Invalidate(); err == nil && allLoggedOut {
			return
		}
	}

	if allLoggedOut && len(m.authenticatedGuards(ctx)) == 0 {
		if err := m.session.Regenerate(); err == nil {
			m.clearAllSessionKeys()
			return
		}
	}

	// Could not confirm clean logout/invalidation: retain quarantine marker so
	// ProtectFromImpersonation stays active and Leave cannot succeed.
	m.session.Put(quarantinedSessionKey, true)
	m.session.Forget(grantTokenSessionKey, actorCredentialSessionKey, m.config.RememberPrefix)
}

func (m *Manager) quarantineOrInvalidate(ctx context.Context, guards ...string) {
	for _, g := range guards {
		if ValidateGuardName(g) == nil {
			if guard, err := m.guards.Guard(g); err == nil && guard != nil {
				_ = guard.QuietLogout(ctx)
			}
		}
	}
	if inv, ok := m.session.(SessionInvalidator); ok && len(m.authenticatedGuards(ctx)) == 0 {
		if err := inv.Invalidate(); err == nil {
			return
		}
	}
	m.session.Put(quarantinedSessionKey, true)
	m.session.Forget(grantTokenSessionKey, actorCredentialSessionKey, m.config.RememberPrefix)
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
	if targetID == "" {
		return false
	}
	if current.AuthIdentifier() == targetID && resolvedName != "" && sameModelType(current, target) {
		return false
	}
	return m.policy.allowTarget(ctx, target)
}

func sameModelType(a, b any) bool {
	ta := reflect.TypeOf(a)
	tb := reflect.TypeOf(b)
	for ta != nil && ta.Kind() == reflect.Pointer {
		ta = ta.Elem()
	}
	for tb != nil && tb.Kind() == reflect.Pointer {
		tb = tb.Elem()
	}
	return ta == tb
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

func (m *Manager) sessionExists(key string) bool {
	if exister, ok := m.session.(SessionExister); ok {
		return exister.Exists(key)
	}
	_, ok := m.session.Get(key)
	return ok || m.session.Has(key)
}

func (m *Manager) currentSessionID() string {
	if p, ok := m.session.(SessionIDProvider); ok {
		return p.ID()
	}
	return ""
}

func (m *Manager) matchesRememberPrefix(name string) bool {
	for _, prefix := range m.config.rememberPrefixes() {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func (m *Manager) findRememberCookies() []RememberCookie {
	if m.cookies == nil {
		return nil
	}
	all := m.cookies.RequestCookies()
	if len(all) == 0 {
		return nil
	}
	names := make([]string, 0, len(all))
	for name, val := range all {
		if val != "" && m.matchesRememberPrefix(name) {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	sort.Strings(names)
	out := make([]RememberCookie, 0, len(names))
	for _, name := range names {
		out = append(out, RememberCookie{Name: name, Value: all[name]})
	}
	return out
}

func (m *Manager) restoreRememberCookies() {
	raw, ok := m.session.Get(m.config.RememberPrefix)
	if !ok || raw == nil {
		return
	}
	m.session.Forget(m.config.RememberPrefix)

	var saved []RememberCookie
	switch v := raw.(type) {
	case []RememberCookie:
		saved = v
	case RememberCookie:
		saved = []RememberCookie{v}
	case *RememberCookie:
		if v != nil {
			saved = []RememberCookie{*v}
		}
	case map[string]any:
		if rc, ok := parseRememberMap(v); ok {
			saved = []RememberCookie{rc}
		}
	case []any:
		// Either legacy 2-element [name, value] or JSON-decoded slice of RememberCookie maps.
		if len(v) == 2 {
			if n, okN := v[0].(string); okN {
				if val, okV := v[1].(string); okV {
					saved = []RememberCookie{{Name: n, Value: val}}
					break
				}
			}
		}
		for _, item := range v {
			if mp, ok := item.(map[string]any); ok {
				if rc, ok := parseRememberMap(mp); ok {
					saved = append(saved, rc)
				}
			}
		}
	}

	if m.cookies == nil {
		return
	}
	for _, rc := range saved {
		if rc.Name == "" || rc.Value == "" || !m.matchesRememberPrefix(rc.Name) {
			continue
		}
		val := rc.Value
		if m.sealer != nil {
			opened, ok := m.sealer.Open(val)
			if !ok || opened == "" {
				continue
			}
			val = opened
		}
		m.cookies.QueueCookie(rc.Name, val)
	}
}

func parseRememberMap(mp map[string]any) (RememberCookie, bool) {
	name, _ := mp["name"].(string)
	val, _ := mp["value"].(string)
	if name == "" || val == "" {
		return RememberCookie{}, false
	}
	return RememberCookie{Name: name, Value: val}, true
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
	if u == nil {
		return "", false
	}
	var material string
	if p, ok := u.(CredentialVersionProvider); ok {
		material = p.AuthCredentialVersion()
	}
	if material == "" {
		material = userPasswordHash(u)
	}
	if material == "" {
		return "", false
	}
	sum := sha256.Sum256([]byte(material))
	return hex.EncodeToString(sum[:]), true
}

func newGrantToken() (string, error) {
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}
