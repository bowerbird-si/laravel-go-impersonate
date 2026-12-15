package impersonate

import (
	"fmt"
	"net/url"
	"strings"
)

// Default configuration values matching config/laravel-impersonate.php in
// lab404/laravel-impersonate 1.7.8.
const (
	// DefaultSessionKey is PHP's config('laravel-impersonate.session_key').
	DefaultSessionKey = "impersonated_by"

	// DefaultSessionGuard is PHP's config('laravel-impersonate.session_guard').
	DefaultSessionGuard = "impersonator_guard"

	// DefaultSessionGuardUsing is PHP's config('laravel-impersonate.session_guard_using').
	DefaultSessionGuardUsing = "impersonator_guard_using"

	// DefaultImpersonatorGuard is PHP's config('laravel-impersonate.default_impersonator_guard').
	DefaultImpersonatorGuard = "web"

	// DefaultTakeRedirectTo is PHP's config('laravel-impersonate.take_redirect_to').
	DefaultTakeRedirectTo = "/"

	// DefaultLeaveRedirectTo is PHP's config('laravel-impersonate.leave_redirect_to').
	DefaultLeaveRedirectTo = "/"

	// DefaultRememberPrefix is PHP's ImpersonateManager::REMEMBER_PREFIX.
	DefaultRememberPrefix = "remember_web"

	// LeaveRedirectToSessionKey is the one-shot session key checked by
	// ImpersonateManager::getLeaveRedirectTo() in PHP.
	LeaveRedirectToSessionKey = "laravel-impersonate:leave_redirect_to"

	// DefaultPasswordHashSessionPrefix is Laravel's session key prefix for
	// per-guard password hashes ("password_hash_<guard>").
	DefaultPasswordHashSessionPrefix = "password_hash_"
)

const (
	maxGuardNameLen = 64
	maxUserIDLen    = 255
	maxKeyLen       = 128
	maxRedirectLen  = 2048
)

// Internal session keys owned by the package (reserved from user config).
const (
	actorCredentialSessionKey = "_impersonate_actor_credential"
	targetIDSessionKey        = "_impersonate_target_id"
	sessionIDBindingKey       = "_impersonate_session_id"
	grantTokenSessionKey      = "_impersonate_grant"
	quarantinedSessionKey     = "_impersonate_quarantined"
)

// reservedSessionPrefixes are Laravel framework and package-owned session
// namespaces that custom session keys must never overwrite.
var reservedSessionPrefixes = []string{
	"_auth",
	"_old_input",
	"_impersonate",
	"laravel-impersonate:",
}

var reservedSessionExact = map[string]bool{
	"errors": true,
	"url":    true,
}

// Config holds the impersonation settings mirroring config/laravel-impersonate.php.
// Construct a baseline with [DefaultConfig] and customize fields as needed.
type Config struct {
	// SessionKey stores the original impersonator's auth identifier.
	// Defaults to "impersonated_by".
	SessionKey string

	// SessionGuard stores the guard name the impersonator was authenticated on.
	// Defaults to "impersonator_guard".
	SessionGuard string

	// SessionGuardUsing stores the guard name used for the impersonated user.
	// Defaults to "impersonator_guard_using".
	SessionGuardUsing string

	// DefaultImpersonatorGuard is the default guard used when none is supplied.
	// Defaults to "web".
	DefaultImpersonatorGuard string

	// TakeRedirectTo is the redirect destination after taking impersonation:
	// a relative URI ("/"), a named route, or "back". Defaults to "/".
	TakeRedirectTo string

	// LeaveRedirectTo is the redirect destination after leaving impersonation:
	// a relative URI ("/"), a named route, or "back". Defaults to "/".
	LeaveRedirectTo string

	// RememberPrefix is the cookie name prefix saved into session on Take and
	// restored on Leave. Defaults to "remember_web".
	RememberPrefix string

	// AdditionalRememberPrefixes lists extra remember-cookie name prefixes that
	// must also be isolated on Take and restored on Leave (for example
	// "remember_web" when RememberPrefix is customized).
	AdditionalRememberPrefixes []string

	// PasswordHashPrefix is the session key prefix used to maintain per-guard
	// password hashes across Take and Leave transitions when PasswordHashKeyFunc
	// is nil. Defaults to "password_hash_".
	PasswordHashPrefix string

	// PasswordHashKeyFunc optionally overrides how the password-hash session key
	// is derived for a given guard name. When nil, PasswordHashPrefix + guard is used.
	PasswordHashKeyFunc func(guard string) string

	// AllowPasswordlessActors permits actors without a password hash or
	// [CredentialVersionProvider] to impersonate. Defaults to false (fail closed)
	// so every restorable actor is bound to a credential version.
	AllowPasswordlessActors bool

	// RequireSealedRememberCookies fails closed with [ErrRememberSealRequired]
	// if remember-me cookies must be saved in session and no [CookieSealer] is
	// configured. Enabled automatically by the laravelimpersonate adapter.
	RequireSealedRememberCookies bool
}

// DefaultConfig returns a [Config] populated with the exact defaults of
// lab404/laravel-impersonate 1.7.8.
func DefaultConfig() Config {
	return Config{
		SessionKey:               DefaultSessionKey,
		SessionGuard:             DefaultSessionGuard,
		SessionGuardUsing:        DefaultSessionGuardUsing,
		DefaultImpersonatorGuard: DefaultImpersonatorGuard,
		TakeRedirectTo:           DefaultTakeRedirectTo,
		LeaveRedirectTo:          DefaultLeaveRedirectTo,
		RememberPrefix:           DefaultRememberPrefix,
		PasswordHashPrefix:       DefaultPasswordHashSessionPrefix,
	}
}

// withDefaults returns a copy of c with zero-value string fields replaced by
// defaults, without hiding explicit invalid values like whitespace.
func (c Config) withDefaults() Config {
	if c.SessionKey == "" {
		c.SessionKey = DefaultSessionKey
	}
	if c.SessionGuard == "" {
		c.SessionGuard = DefaultSessionGuard
	}
	if c.SessionGuardUsing == "" {
		c.SessionGuardUsing = DefaultSessionGuardUsing
	}
	if c.DefaultImpersonatorGuard == "" {
		c.DefaultImpersonatorGuard = DefaultImpersonatorGuard
	}
	if c.TakeRedirectTo == "" {
		c.TakeRedirectTo = DefaultTakeRedirectTo
	}
	if c.LeaveRedirectTo == "" {
		c.LeaveRedirectTo = DefaultLeaveRedirectTo
	}
	if c.RememberPrefix == "" {
		c.RememberPrefix = DefaultRememberPrefix
	}
	if c.PasswordHashPrefix == "" {
		c.PasswordHashPrefix = DefaultPasswordHashSessionPrefix
	}
	if len(c.AdditionalRememberPrefixes) > 0 {
		cp := make([]string, len(c.AdditionalRememberPrefixes))
		copy(cp, c.AdditionalRememberPrefixes)
		c.AdditionalRememberPrefixes = cp
	}
	return c
}

// Clone returns a deep copy of c with independent slice storage so mutating
// the returned value cannot affect the original configuration.
func (c Config) Clone() Config {
	if len(c.AdditionalRememberPrefixes) > 0 {
		cp := make([]string, len(c.AdditionalRememberPrefixes))
		copy(cp, c.AdditionalRememberPrefixes)
		c.AdditionalRememberPrefixes = cp
	}
	return c
}

// Validate checks that every configuration value is well-formed, does not
// overlap reserved framework/package session namespaces or dot-addressed paths,
// does not collide with another key, and is safe against redirect injection.
func (c Config) Validate() error {
	return c.ValidateForGuards(c.DefaultImpersonatorGuard)
}

// ValidateForGuards runs [Config.Validate] and additionally checks that derived
// password-hash session keys for every listed guard name are valid and do not
// collide with impersonation keys or reserved namespaces.
func (c Config) ValidateForGuards(guards ...string) error {
	for _, item := range []struct {
		name string
		val  string
	}{
		{"session_key", c.SessionKey},
		{"session_guard", c.SessionGuard},
		{"session_guard_using", c.SessionGuardUsing},
		{"remember_prefix", c.RememberPrefix},
		{"password_hash_prefix", c.PasswordHashPrefix},
	} {
		if err := ValidateSessionKey(item.val); err != nil {
			return fmt.Errorf("%w: %s: %v", ErrInvalidConfig, item.name, err)
		}
		if isReservedSessionKey(item.val) {
			return fmt.Errorf("%w: %s (%q) overlaps a reserved session namespace", ErrInvalidConfig, item.name, item.val)
		}
	}

	for _, extra := range c.AdditionalRememberPrefixes {
		if err := ValidateSessionKey(extra); err != nil {
			return fmt.Errorf("%w: additional_remember_prefix %q: %v", ErrInvalidConfig, extra, err)
		}
		if isReservedSessionKey(extra) {
			return fmt.Errorf("%w: additional_remember_prefix %q overlaps a reserved session namespace", ErrInvalidConfig, extra)
		}
		if strings.HasPrefix(extra, DefaultPasswordHashSessionPrefix) {
			return fmt.Errorf("%w: additional_remember_prefix %q overlaps reserved prefix %q", ErrInvalidConfig, extra, DefaultPasswordHashSessionPrefix)
		}
	}

	if err := ValidateGuardName(c.DefaultImpersonatorGuard); err != nil {
		return fmt.Errorf("%w: default_impersonator_guard: %v", ErrInvalidConfig, err)
	}

	keys := []struct {
		name string
		val  string
	}{
		{"session_key", c.SessionKey},
		{"session_guard", c.SessionGuard},
		{"session_guard_using", c.SessionGuardUsing},
		{"remember_prefix", c.RememberPrefix},
		{"password_hash_prefix", c.PasswordHashPrefix},
	}
	seen := make(map[string]string, len(keys))
	for _, item := range keys {
		if prev, exists := seen[item.val]; exists {
			return fmt.Errorf("%w: %s collides with %s (%q)", ErrInvalidConfig, item.name, prev, item.val)
		}
		seen[item.val] = item.name
	}

	// Reserve both the configured password_hash_prefix and Laravel's built-in
	// "password_hash_" namespace for all impersonation session keys.
	for _, item := range keys[:4] {
		if strings.HasPrefix(item.val, c.PasswordHashPrefix) {
			return fmt.Errorf("%w: %s (%q) collides with password_hash_prefix (%q)", ErrInvalidConfig, item.name, item.val, c.PasswordHashPrefix)
		}
		if strings.HasPrefix(item.val, DefaultPasswordHashSessionPrefix) {
			return fmt.Errorf("%w: %s (%q) overlaps reserved prefix %q", ErrInvalidConfig, item.name, item.val, DefaultPasswordHashSessionPrefix)
		}
	}

	// Ensure derived password-hash keys for the default guard and every supplied
	// guard do not collide with impersonation session keys or reserved namespaces.
	allGuards := make([]string, 0, len(guards)+1)
	allGuards = append(allGuards, c.DefaultImpersonatorGuard)
	allGuards = append(allGuards, guards...)
	checkedGuards := make(map[string]bool, len(allGuards))
	for _, g := range allGuards {
		if g == "" || checkedGuards[g] {
			continue
		}
		checkedGuards[g] = true
		if err := ValidateGuardName(g); err != nil {
			return fmt.Errorf("%w: guard %q: %v", ErrInvalidConfig, g, err)
		}
		hashKey := c.PasswordHashKey(g)
		if hashKey == "" {
			continue
		}
		if err := ValidateSessionKey(hashKey); err != nil {
			return fmt.Errorf("%w: password_hash_key(%s): %v", ErrInvalidConfig, g, err)
		}
		if prev, exists := seen[hashKey]; exists {
			return fmt.Errorf("%w: password_hash_key(%s) collides with %s (%q)", ErrInvalidConfig, g, prev, hashKey)
		}
		if isReservedSessionKey(hashKey) {
			return fmt.Errorf("%w: password_hash_key(%s) overlaps a reserved session namespace", ErrInvalidConfig, g)
		}
	}

	if err := ValidateRedirectTarget(c.TakeRedirectTo); err != nil {
		return fmt.Errorf("%w: take_redirect_to: %v", ErrInvalidConfig, err)
	}
	if err := ValidateRedirectTarget(c.LeaveRedirectTo); err != nil {
		return fmt.Errorf("%w: leave_redirect_to: %v", ErrInvalidConfig, err)
	}

	return nil
}

func isReservedSessionKey(key string) bool {
	if reservedSessionExact[key] {
		return true
	}
	for _, prefix := range reservedSessionPrefixes {
		if strings.HasPrefix(key, prefix) {
			return true
		}
	}
	return false
}

// PasswordHashKey returns the session key that stores the password hash or
// fingerprint for guard. Returns "" if guard is empty or invalid.
func (c Config) PasswordHashKey(guard string) string {
	if ValidateGuardName(guard) != nil {
		return ""
	}
	if c.PasswordHashKeyFunc != nil {
		return c.PasswordHashKeyFunc(guard)
	}
	prefix := c.PasswordHashPrefix
	if prefix == "" {
		prefix = DefaultPasswordHashSessionPrefix
	}
	return prefix + guard
}

// AllSessionKeys returns every session key managed by this configuration,
// including internal binding and quarantine markers.
func (c Config) AllSessionKeys() []string {
	return []string{
		c.SessionKey,
		c.SessionGuard,
		c.SessionGuardUsing,
		c.RememberPrefix,
		actorCredentialSessionKey,
		targetIDSessionKey,
		sessionIDBindingKey,
		grantTokenSessionKey,
		quarantinedSessionKey,
	}
}

func (c Config) rememberPrefixes() []string {
	out := make([]string, 0, 1+len(c.AdditionalRememberPrefixes))
	if c.RememberPrefix != "" {
		out = append(out, c.RememberPrefix)
	}
	for _, extra := range c.AdditionalRememberPrefixes {
		if extra != "" && extra != c.RememberPrefix {
			out = append(out, extra)
		}
	}
	return out
}

// ValidateGuardName checks that guard is a safe ASCII guard identifier
// (1..64 characters of [A-Za-z0-9._-], starting with a letter or digit).
func ValidateGuardName(guard string) error {
	if guard == "" || len(guard) > maxGuardNameLen {
		return ErrInvalidGuard
	}
	for i := 0; i < len(guard); i++ {
		b := guard[i]
		isAlphaNum := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
		if i == 0 && !isAlphaNum {
			return ErrInvalidGuard
		}
		if !isAlphaNum && b != '_' && b != '-' && b != '.' {
			return ErrInvalidGuard
		}
	}
	return nil
}

// ValidateUserID checks that id is non-empty, within max length, and free of
// ASCII control characters or NUL bytes.
func ValidateUserID(id string) error {
	if id == "" || len(id) > maxUserIDLen {
		return ErrInvalidUserID
	}
	if strings.TrimSpace(id) == "" {
		return ErrInvalidUserID
	}
	for i := 0; i < len(id); i++ {
		b := id[i]
		if b < 0x20 || b == 0x7f {
			return ErrInvalidUserID
		}
	}
	return nil
}

// ValidateSessionKey checks that key is non-empty, bounded, contains no
// whitespace or control characters, and contains no '.' (preventing
// parent/child collisions in dot-addressed session stores).
func ValidateSessionKey(key string) error {
	if key == "" || len(key) > maxKeyLen {
		return ErrInvalidConfig
	}
	for i := 0; i < len(key); i++ {
		b := key[i]
		if b <= 0x20 || b == 0x7f || b == '.' {
			return ErrInvalidConfig
		}
	}
	return nil
}

// ValidateRedirectTarget validates a configured or session-supplied redirect
// destination. It permits:
//   - "back"
//   - a safe relative path starting with "/" (rejecting "//", backslashes, and
//     control characters)
//   - a named route token composed of [A-Za-z0-9._-]
func ValidateRedirectTarget(target string) error {
	if target == "" || len(target) > maxRedirectLen {
		return ErrInvalidRedirect
	}
	if target == "back" {
		return nil
	}
	if hasControlOrBackslash(target) {
		return ErrInvalidRedirect
	}
	if strings.HasPrefix(target, "/") {
		return ValidateRedirectURI(target)
	}
	for i := 0; i < len(target); i++ {
		b := target[i]
		ok := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '.' || b == '_' || b == '-'
		if !ok {
			return ErrInvalidRedirect
		}
	}
	return nil
}

// ValidateRedirectURI validates a concrete redirect URI to ensure it is a
// safe relative path on the same origin (starting with "/", never "//", no
// backslashes, no control characters, and no embedded host/scheme).
func ValidateRedirectURI(uri string) error {
	if uri == "" || len(uri) > maxRedirectLen {
		return ErrInvalidRedirect
	}
	if hasControlOrBackslash(uri) {
		return ErrInvalidRedirect
	}
	if !strings.HasPrefix(uri, "/") || strings.HasPrefix(uri, "//") {
		return ErrInvalidRedirect
	}
	parsed, err := url.Parse(uri)
	if err != nil {
		return ErrInvalidRedirect
	}
	if parsed.Scheme != "" || parsed.Host != "" || parsed.User != nil {
		return ErrInvalidRedirect
	}
	return nil
}

// ResolveRedirectTarget resolves target into a safe redirect URI or indicates
// a "back" redirect. If routeLookup is non-nil and target is not "back",
// routeLookup is consulted first (matching PHP's route($target) fallback).
// Any resolved URL that is not a safe relative path (or matching sameOriginHost)
// is rejected with [ErrInvalidRedirect].
func ResolveRedirectTarget(target string, routeLookup func(name string) (string, bool), sameOriginHost string) (location string, isBack bool, err error) {
	if err := ValidateRedirectTarget(target); err != nil {
		return "", false, err
	}
	if target == "back" {
		return "", true, nil
	}
	if routeLookup != nil {
		if resolved, ok := routeLookup(target); ok && resolved != "" {
			if safe, ok := sanitizeLocation(resolved, sameOriginHost); ok {
				return safe, false, nil
			}
			return "", false, ErrInvalidRedirect
		}
	}
	if err := ValidateRedirectURI(target); err != nil {
		return "", false, err
	}
	return target, false, nil
}

// SanitizeBackURL returns a safe same-origin redirect destination for "back"
// redirects using referer, then sessionPrevious, and finally "/".
// Any candidate pointing to another host, using a non-HTTP(S) scheme, or
// containing backslashes or control characters is ignored.
func SanitizeBackURL(referer, sessionPrevious, expectedHost string) string {
	for _, candidate := range []string{referer, sessionPrevious} {
		if safe, ok := sanitizeLocation(candidate, expectedHost); ok {
			return safe
		}
	}
	return "/"
}

// sanitizeLocation accepts either a safe relative path or an absolute HTTP(S)
// URL whose host matches expectedHost (case-insensitively), returning a safe
// relative path+query+fragment so redirects never leave the origin.
func sanitizeLocation(raw, expectedHost string) (string, bool) {
	if raw == "" || len(raw) > maxRedirectLen || hasControlOrBackslash(raw) {
		return "", false
	}
	if strings.HasPrefix(raw, "/") {
		if ValidateRedirectURI(raw) != nil {
			return "", false
		}
		return raw, true
	}
	if expectedHost == "" {
		return "", false
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	scheme := strings.ToLower(parsed.Scheme)
	if (scheme != "http" && scheme != "https") || parsed.Host == "" || parsed.User != nil {
		return "", false
	}
	if !strings.EqualFold(parsed.Host, expectedHost) {
		return "", false
	}
	path := parsed.EscapedPath()
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		return "", false
	}
	var b strings.Builder
	b.WriteString(path)
	if parsed.RawQuery != "" {
		b.WriteByte('?')
		b.WriteString(parsed.RawQuery)
	}
	if parsed.Fragment != "" {
		b.WriteByte('#')
		b.WriteString(parsed.EscapedFragment())
	}
	out := b.String()
	if ValidateRedirectURI(out) != nil {
		return "", false
	}
	return out, true
}

func hasControlOrBackslash(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x20 || b == 0x7f || b == '\\' {
			return true
		}
	}
	return false
}
