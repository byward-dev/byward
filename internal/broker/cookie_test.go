package broker

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"net/http"
	"net/http/httptest"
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

// CookieNames is the one list of the broker's cookie names (#1111), pinned as literals. Every cookie
// the broker sets is named from it: each setCookie call names one of the broker's cookie-name
// functions (or, to expire a login, the cookie read back under one), each hostPrefixed call begins
// with one of the list's consts, and each name function's cookie, in both modes, begins with a list
// entry once its __Host- prefix is gone. The calls are found in the parsed source, however they are
// spelt, and setCookie is the package's one http.SetCookie call. So a new cookie that the list misses
// fails here.
func TestEveryCookieTheBrokerSetsIsNamedInCookieNames(t *testing.T) {
	if got, want := CookieNames(), []string{"byw_login_", "byw_consent_", "byw_hint_"}; !slices.Equal(got, want) {
		t.Fatalf("CookieNames() = %q, want %q", got, want)
	}
	named := []string{"b.cookieName(", "b.bindingCookie()", "b.hintCookie()"}
	consts := []string{"loginPrefix", "consentPrefix", "hintPrefix"}
	calls := map[string]int{}
	fset := token.NewFileSet()
	for _, p := range gosource.Package(t, ".") {
		f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			ast.Inspect(fd, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				at := fset.Position(call.Pos())
				switch fn := types.ExprString(sel); {
				case sel.Sel.Name == "setCookie":
					calls["setCookie"]++
					name := types.ExprString(call.Args[1])
					expiresLogin := fd.Name.Name == "expireLogin" && name == "c.Name" // c: read back by cookieName
					if !expiresLogin && !slices.ContainsFunc(named, func(n string) bool { return strings.HasPrefix(name, n) }) {
						t.Errorf("%s sets a cookie named by %s, not by one of the broker's cookie-name functions", at, name)
					}
				case sel.Sel.Name == "hostPrefixed":
					calls["hostPrefixed"]++
					first, _ := call.Args[0].(*ast.Ident) // a const alone (a prefix to match), or the first of a concatenation
					if bin, ok := call.Args[0].(*ast.BinaryExpr); ok && bin.Op == token.ADD {
						first, _ = bin.X.(*ast.Ident)
					}
					if first == nil || !slices.Contains(consts, first.Name) {
						t.Errorf("%s names a cookie %s, which begins with none of CookieNames' consts", at, types.ExprString(call.Args[0]))
					}
				case fn == "http.SetCookie":
					calls[fn]++
				}
				return true
			})
		}
	}
	// Today 5 setCookie calls and 3 hostPrefixed ones: a scan that finds none checks nothing.
	if calls["setCookie"] == 0 || calls["hostPrefixed"] == 0 || calls["http.SetCookie"] != 1 {
		t.Errorf("calls found = %v: want setCookie and hostPrefixed calls, and one http.SetCookie, setCookie's own", calls)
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
	seen := false                     // setCookie's own call: without it the scan has gone blind
	for _, f := range gosource.Read(t, root) {
		p, src := f.Rel, f.Src
		if p == "internal/broker/cookie.go" {
			seen = bytes.Contains(src, []byte("http.SetCookie("))
			continue
		}
		patterns := []string{"http.SetCookie(", `.Set("Set-Cookie"`, `.Add("Set-Cookie"`, `["Set-Cookie"] =`}
		if p == "internal/upstream/relay/relay.go" {
			patterns = patterns[:3] // dropOwnSetCookies puts back the upstream's own
		}
		for _, s := range patterns {
			if bytes.Contains(src, []byte(s)) {
				t.Errorf("%s writes a cookie (%s) outside the broker's setCookie", p, s)
			}
		}
	}
	if !seen {
		t.Error("the scan does not see internal/broker/cookie.go call http.SetCookie: it went blind, or the call moved and this test should say so")
	}
}
