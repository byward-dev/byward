package broker

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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

// CookieNames is the one list of the broker's cookie names (#1111): pinned as literals, and every
// cookie the broker sets, in both modes, begins with one of them once its __Host- prefix is gone, so
// a new cookie that the list misses fails here.
func TestEveryCookieTheBrokerSetsIsNamedInCookieNames(t *testing.T) {
	if got, want := CookieNames(), []string{"byw_login_", "byw_consent_", "byw_hint_"}; !slices.Equal(got, want) {
		t.Fatalf("CookieNames() = %q, want %q", got, want)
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
// repository writes a Set-Cookie.
func TestOnlySetCookieWritesACookie(t *testing.T) {
	root := filepath.Join("..", "..") // the repository: internal/ and cmd/
	for _, p := range gosource.Tree(t, root) {
		if p == "internal/broker/cookie.go" {
			continue
		}
		src, err := os.ReadFile(filepath.Join(root, p)) //nolint:gosec // G304: this repository's own sources
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range []string{"http.SetCookie(", `.Set("Set-Cookie"`, `.Add("Set-Cookie"`} {
			if bytes.Contains(src, []byte(s)) {
				t.Errorf("%s writes a cookie (%s) outside the broker's setCookie", p, s)
			}
		}
	}
}
