package broker

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/testutil/gosource"
)

// Every broker cookie is written by setCookie, so ADR-0010 §10's attributes are pinned here for
// both modes, for a cookie set and one deleted.
func TestCookiePolicy(t *testing.T) {
	cases := []struct {
		name     string
		secure   bool // Secure, and the __Host- prefix
		value    string
		maxAge   int // -1 deletes
		wantName string
	}{
		{"secure set", true, "v", 600, "__Host-byw_x"},
		{"secure delete", true, "", -1, "__Host-byw_x"},
		{"loopback http set", false, "v", 600, "byw_x"},
		{"loopback http delete", false, "", -1, "byw_x"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := &Broker{cfg: Config{SecureCookies: c.secure}}
			w := httptest.NewRecorder()
			b.setCookie(w, b.hostPrefixed("byw_x"), c.value, c.maxAge)
			got := w.Result().Cookies()
			if len(got) != 1 {
				t.Fatalf("cookies = %v, want one", got)
			}
			k := got[0]
			if k.Name != c.wantName || k.Value != c.value || k.Path != "/" || k.Domain != "" || !k.HttpOnly || k.Secure != c.secure ||
				k.SameSite != http.SameSiteLaxMode || k.MaxAge != c.maxAge {
				t.Fatalf("cookie %+v: want %s, Path=/, no Domain, HttpOnly, Secure=%v, SameSite=Lax, MaxAge=%d", k, c.wantName, c.secure, c.maxAge)
			}
		})
	}
}

// CookieNames is the one list of the broker's cookie names (#1111), pinned as literals. Every cookie
// the broker sets is named from it: each setCookie call names one of the broker's cookie-name
// functions (or, to expire a login, the cookie read back under one), each hostPrefixed call begins
// with one of the list's consts, and each name function's cookie, in both modes, begins with a list
// entry once its __Host- prefix is gone. So a new cookie that the list misses fails here.
func TestEveryCookieTheBrokerSetsIsNamedInCookieNames(t *testing.T) {
	if got, want := CookieNames(), []string{"byw_login_", "byw_consent_", "byw_hint_"}; !slices.Equal(got, want) {
		t.Fatalf("CookieNames() = %q, want %q", got, want)
	}
	named := []string{"b.cookieName(", "b.bindingCookie()", "b.hintCookie()", "c.Name"} // c: expireLogin's, read back by cookieName
	setCookie := regexp.MustCompile(`setCookie\(w, ([^,]+),`)
	hostPrefixed := regexp.MustCompile(`hostPrefixed\(([^)]*)\)`)
	for _, p := range gosource.Package(t, ".") {
		src, err := os.ReadFile(p) //nolint:gosec // G304: this package's own sources
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range setCookie.FindAllSubmatch(src, -1) {
			if !slices.ContainsFunc(named, func(n string) bool { return strings.HasPrefix(string(m[1]), n) }) {
				t.Errorf("%s sets a cookie named by %s, not by one of the broker's cookie-name functions", p, m[1])
			}
		}
		for _, m := range hostPrefixed.FindAllSubmatch(src, -1) {
			arg := string(m[1])
			if arg != "name string" && !slices.ContainsFunc([]string{"loginPrefix + ", "consentPrefix + ", "hintPrefix + "}, func(c string) bool { return strings.HasPrefix(arg, c) }) {
				t.Errorf("%s names a cookie %s, which begins with none of CookieNames' consts", p, arg)
			}
		}
	}
	for _, secure := range []bool{true, false} {
		b := &Broker{cfg: Config{SecureCookies: secure, Issuer: "https://mcp.example.com"}}
		for _, name := range []string{b.cookieName("0123456789abcdef0123"), b.bindingCookie(), b.hintCookie()} {
			bare := strings.TrimPrefix(name, "__Host-")
			if !slices.ContainsFunc(CookieNames(), func(p string) bool { return strings.HasPrefix(bare, p) }) {
				t.Errorf("secure=%v: the cookie %q is named in no CookieNames entry", secure, name)
			}
		}
	}
}

// Every cookie byward sets goes through setCookie, so CookieNames, which the test above checks
// against setCookie's callers, is every cookie byward sets: no other non-test Go file of the
// repository writes a Set-Cookie. The relay, which passes on an upstream's own Set-Cookie headers,
// is the one file that assigns them.
func TestOnlySetCookieWritesACookie(t *testing.T) {
	root := filepath.Join("..", "..") // the repository: internal/ and cmd/
	for _, p := range gosource.Tree(t, root) {
		if p == "internal/broker/cookie.go" {
			continue
		}
		patterns := []string{"http.SetCookie(", `.Set("Set-Cookie"`, `.Add("Set-Cookie"`, `["Set-Cookie"] =`}
		if p == "internal/upstream/relay/relay.go" {
			patterns = patterns[:3] // dropOwnSetCookies puts back the upstream's own
		}
		src, err := os.ReadFile(filepath.Join(root, p)) //nolint:gosec // G304: this repository's own sources
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range patterns {
			if bytes.Contains(src, []byte(s)) {
				t.Errorf("%s writes a cookie (%s) outside the broker's setCookie", p, s)
			}
		}
	}
}
