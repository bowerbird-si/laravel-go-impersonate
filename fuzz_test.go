package impersonate_test

import (
	"net/url"
	"strings"
	"testing"

	"github.com/bowerbird-si/laravel-go-impersonate"
)

func FuzzValidateRedirectTarget(f *testing.F) {
	seeds := []string{
		"",
		"/",
		"/dashboard",
		"/users?page=2#top",
		"back",
		"dashboard",
		"impersonate.leave",
		"//evil.example/phish",
		"https://evil.example/phish",
		"http://evil.example/",
		"javascript:alert(1)",
		"/\r\nSet-Cookie: a=b",
		"/ok\x00evil",
		`/\evil.example`,
		strings.Repeat("a", 3000),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, target string) {
		err := impersonate.ValidateRedirectTarget(target)
		if err != nil {
			return
		}
		if strings.ContainsAny(target, "\r\n\x00\\") {
			t.Fatalf("accepted control char or backslash: %q", target)
		}
		if strings.HasPrefix(target, "//") {
			t.Fatalf("accepted scheme-relative target: %q", target)
		}
		if strings.HasPrefix(strings.ToLower(target), "javascript:") {
			t.Fatalf("accepted javascript target: %q", target)
		}
		if strings.HasPrefix(target, "/") {
			u, err := url.Parse(target)
			if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil {
				t.Fatalf("accepted unsafe relative URI: %q", target)
			}
		}
	})
}

func FuzzSanitizeBackURL(f *testing.F) {
	f.Add("https://app.example.test/users?page=1", "/fallback", "app.example.test")
	f.Add("https://evil.example/phish", "https://app.example.test/safe", "app.example.test")
	f.Add("//evil.example/phish", "", "app.example.test")
	f.Add("/local/path?a=1#frag", "/", "app.example.test")
	f.Add("javascript:alert(1)", `/\evil.example`, "app.example.test")
	f.Add("https://user:pass@app.example.test/x", "", "app.example.test")
	f.Add("/bad\r\nHeader: x", "", "app.example.test")

	f.Fuzz(func(t *testing.T, referer, prev, host string) {
		got := impersonate.SanitizeBackURL(referer, prev, host)
		if !strings.HasPrefix(got, "/") || strings.HasPrefix(got, "//") {
			t.Fatalf("SanitizeBackURL returned unsafe location %q", got)
		}
		if strings.ContainsAny(got, "\r\n\x00\\") {
			t.Fatalf("SanitizeBackURL returned control/backslash in %q", got)
		}
		if err := impersonate.ValidateRedirectURI(got); err != nil {
			t.Fatalf("SanitizeBackURL output %q failed ValidateRedirectURI: %v", got, err)
		}
	})
}

func FuzzValidateGuardName(f *testing.F) {
	seeds := []string{"", "web", "admin", "other_user", "guard-1.a", "../etc", "a/b", "web\n", " web", strings.Repeat("g", 100)}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, guard string) {
		if err := impersonate.ValidateGuardName(guard); err == nil {
			if guard == "" || len(guard) > 64 || strings.ContainsAny(guard, "/\\ \t\r\n\x00") {
				t.Fatalf("accepted invalid guard name %q", guard)
			}
		}
	})
}

func FuzzValidateUserID(f *testing.F) {
	seeds := []string{"", "1", "user@example.test", "   ", "id\r\n", "id\x00", strings.Repeat("1", 300)}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, id string) {
		if err := impersonate.ValidateUserID(id); err == nil {
			if strings.TrimSpace(id) == "" || len(id) > 255 || strings.ContainsAny(id, "\r\n\x00") {
				t.Fatalf("accepted invalid user ID %q", id)
			}
		}
	})
}
