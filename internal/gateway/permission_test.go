package gateway

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/resource"
)

// permits is a Config.Permit over upstream a's rules: each caller, by subject, may use the items of a
// listed for it, as "<kind's noun> <name>", by the rule "rule-<subject>"; upstream b has no rules. Its allowances
// change while a test runs, as a caller's next token's claims may.
type permits struct {
	mu      sync.Mutex
	allowed map[string][]string
	refused []string
}

func (p *permits) permit(r *http.Request, k *Kind, upstream, name string) (string, bool) {
	if upstream != "a" {
		return "", true
	}
	id, _ := resource.IdentityFrom(r.Context())
	p.mu.Lock()
	defer p.mu.Unlock()
	if slices.Contains(p.allowed[id.Subject], k.Noun+" "+name) { // by kind too: the gateway must ask of each item's own
		return "rule-" + id.Subject, true
	}
	return "denied", false
}

func (p *permits) refuse(_ *http.Request, k *Kind, upstream, name string) {
	p.mu.Lock()
	p.refused = append(p.refused, k.Noun+" "+upstream+"/"+name)
	p.mu.Unlock()
}

func (p *permits) allow(subject string, names ...string) {
	p.mu.Lock()
	p.allowed[subject] = names
	p.mu.Unlock()
}

// caller is a user caller, by subject.
func caller(subject string) resource.Identity {
	return resource.Identity{Subject: subject, PrincipalType: resource.PrincipalUser, ExpiresAt: time.Now().Add(time.Hour)}
}

// twoItems is each kind's two items of an upstream: its tools and prompts x and y, its resources'
// URIs file:///x and file:///y.
func twoItems(k *Kind) []string {
	if k == Resources {
		return []string{"file:///x", "file:///y"}
	}
	return []string{"x", "y"}
}

// upstreamWith serves items as every kind's.
func upstreamWith(name string, items []string) *fakeUpstream {
	return &fakeUpstream{name: name, tools: items, prompts: items, uris: items}
}

// A name a tool permission refuses is missing from the caller's list of its kind, and a call to it
// is answered exactly, byte for byte, as a call to a name the upstream does not serve, in both eras
// (§11: refused means unknown). It reaches no upstream, and is told to Refused for the audit (§15).
// An allowed call reaches its upstream, with the rule that allowed it; an upstream without rules is
// whole.
func TestARefusedNameIsMissingFromListsAndAnsweredAsOneNoUpstreamServes(t *testing.T) {
	alice := caller("alice")
	for _, k := range kinds {
		t.Run(k.Noun, func(t *testing.T) {
			x, y := twoItems(k)[0], twoItems(k)[1]
			p := &permits{allowed: map[string][]string{"alice": {k.Noun + " " + x}}}
			a, b := upstreamWith("a", twoItems(k)), upstreamWith("b", twoItems(k))
			ring := legacyRing(t)
			g, ev := newGateway(t, time.Now, a, b)
			legacy, _ := legacyGateway(t, ring, time.Now, a, b)
			for _, gw := range []*Gateway{g, legacy} {
				gw.c.Permit, gw.c.Refused = p.permit, p.refuse
			}
			var routed []string
			g.c.Routed = func(_ *http.Request, _ *Kind, u, name, rule string) { routed = append(routed, u+"/"+name+" "+rule) }
			// The same upstreams with a serving x only, and no rules: what an unknown name gets.
			plain, _ := newGateway(t, time.Now, upstreamWith("a", []string{x}), upstreamWith("b", twoItems(k)))
			plainLegacy, _ := legacyGateway(t, ring, time.Now, upstreamWith("a", []string{x}), upstreamWith("b", twoItems(k)))

			list := postID(g, alice, k.list, "")
			if got, want := listedRaw(t, k, list), []string{"a" + k.sep + x, "b" + k.sep + x, "b" + k.sep + y}; !slices.Equal(got, want) {
				t.Fatalf("listed %v, want %v", got, want)
			}
			if got, want := listedRaw(t, k, postID(plain, alice, k.list, "")), listedRaw(t, k, list); !slices.Equal(got, want) {
				t.Fatalf("the refused list %v differs from the one without y %v", want, got)
			}

			refusedName := `"` + k.key() + `":"a` + k.sep + y + `"`
			got, want := postID(g, alice, k.call, refusedName), postID(plain, alice, k.call, refusedName)
			if !bytes.Equal(got.Body.Bytes(), want.Body.Bytes()) || got.Code != want.Code || !strings.Contains(got.Body.String(), "-32602") {
				t.Errorf("2026-07-28: refused %d %s, unknown %d %s", got.Code, got.Body, want.Code, want.Body)
			}
			legacyCall := `{"jsonrpc":"2.0","id":3,"method":"` + k.call + `","params":{` + refusedName + `}}`
			lg := legacyPostID(legacy, alice, initialized(t, legacy, "alice"), legacyCall)
			lw := legacyPostID(plainLegacy, alice, initialized(t, plainLegacy, "alice"), legacyCall)
			if !bytes.Equal(lg.Body.Bytes(), lw.Body.Bytes()) || lg.Code != lw.Code || !strings.Contains(lg.Body.String(), "-32602") {
				t.Errorf("2025-11-25: refused %d %s, unknown %d %s", lg.Code, lg.Body, lw.Code, lw.Body)
			}
			if want := []string{k.Noun + " a/" + y, k.Noun + " a/" + y}; !slices.Equal(p.refused, want) {
				t.Errorf("refused %v, want %v", p.refused, want)
			}
			if _, bodies := a.requests(); slices.ContainsFunc(bodies, func(b string) bool { return strings.Contains(b, k.call) }) {
				t.Errorf("a refused %s reached its upstream", k.Noun)
			}
			if len(ev.hidden) != 0 { // hidden is the whole upstream's, shown unauthenticated; a refusal is per caller
				t.Errorf("hidden %v: a refused name is not hidden", ev.hidden)
			}

			if w := postID(g, alice, k.call, `"`+k.key()+`":"a`+k.sep+x+`"`); w.Code != http.StatusOK || strings.Contains(w.Body.String(), `"error"`) {
				t.Errorf("an allowed call: %d %s", w.Code, w.Body)
			}
			if w := postID(g, alice, k.call, `"`+k.key()+`":"b`+k.sep+y+`"`); w.Code != http.StatusOK || strings.Contains(w.Body.String(), `"error"`) {
				t.Errorf("a call to the upstream without rules: %d %s", w.Code, w.Body)
			}
			if want := []string{"a/" + x + " rule-alice", "b/" + y + " "}; !slices.Equal(routed, want) {
				t.Errorf("routed %v, want %v", routed, want)
			}
		})
	}
}

// While an upstream is left out of a list, its last good list still resolves calls (§5), and a name
// a tool permission refuses is still answered as one no upstream serves, not as unavailable: the
// answer never tells the caller the name exists (§11), and it is told to Refused for the audit (§15).
// Another upstream, b, listing the same names and still up, keeps serving them.
func TestARefusedNameOfALeftOutUpstreamIsAnsweredAsUnknown(t *testing.T) {
	alice := caller("alice")
	for _, k := range kinds {
		t.Run(k.Noun, func(t *testing.T) {
			x, y := twoItems(k)[0], twoItems(k)[1]
			p := &permits{allowed: map[string][]string{"alice": {k.Noun + " " + x}}}
			a := upstreamWith("a", twoItems(k))
			g, _ := newGateway(t, time.Now, a, upstreamWith("b", twoItems(k)))
			g.c.Permit, g.c.Refused = p.permit, p.refuse
			// The same upstreams, a serving x only, and no rules, a left out too: what an unknown name gets.
			pa := upstreamWith("a", []string{x})
			plain, _ := newGateway(t, time.Now, pa, upstreamWith("b", twoItems(k)))
			for _, gw := range []*Gateway{g, plain} {
				postID(gw, alice, k.list, "") // a's last good list
			}
			a.setDown(true)
			pa.setDown(true)
			if got, want := listedRaw(t, k, postID(g, alice, k.list, "")), []string{"b" + k.sep + x, "b" + k.sep + y}; !slices.Equal(got, want) {
				t.Fatalf("listed %v while a is left out, want b's %v", got, want)
			}
			refusedName := `"` + k.key() + `":"a` + k.sep + y + `"`
			got, want := postID(g, alice, k.call, refusedName), postID(plain, alice, k.call, refusedName)
			if !bytes.Equal(got.Body.Bytes(), want.Body.Bytes()) || got.Code != want.Code || !strings.Contains(got.Body.String(), "-32602") {
				t.Errorf("refused %d %s, unknown %d %s", got.Code, got.Body, want.Code, want.Body)
			}
			if want := []string{k.Noun + " a/" + y}; !slices.Equal(p.refused, want) {
				t.Errorf("refused %v, want %v", p.refused, want)
			}
			if w := postID(g, alice, k.call, `"`+k.key()+`":"a`+k.sep+x+`"`); !strings.Contains(w.Body.String(), "temporarily unavailable") {
				t.Errorf("an allowed call to the left-out upstream: %d %s", w.Code, w.Body)
			}
			if w := postID(g, alice, k.call, `"`+k.key()+`":"b`+k.sep+y+`"`); strings.Contains(w.Body.String(), `"error"`) || strings.Contains(w.Body.String(), "temporarily unavailable") {
				t.Errorf("b's %s, which a's rule refuses as a's: %d %s", y, w.Code, w.Body)
			}
		})
	}
}

// Two callers with different rules share an upstream: each sees only their own view, in either
// order, and neither's cached list lets the other call what the other may not. A change of a
// caller's allowances (their next token's claims) applies to their next list and call, from the
// cached list too: the cache holds the upstream's whole list, and each merge decides anew (§12). The
// rules are a's: b, listing the same names, is open to both, and its items never take a's decisions.
func TestTwoCallersOfOneUpstreamEachSeeOnlyTheirOwnView(t *testing.T) {
	a, b := upstreamWith("a", []string{"x", "y"}), upstreamWith("b", []string{"x", "y"})
	g, _ := newGateway(t, time.Now, a, b)
	p := &permits{allowed: map[string][]string{"alice": {"tool x"}, "bob": {"tool y"}}}
	g.c.Permit, g.c.Refused = p.permit, p.refuse
	alice, bob := caller("alice"), caller("bob")
	for _, round := range []struct {
		first, second resource.Identity
	}{{alice, bob}, {bob, alice}} {
		for _, id := range []resource.Identity{round.first, round.second} {
			want := map[string][]string{"alice": {"a_x", "b_x", "b_y"}, "bob": {"a_y", "b_x", "b_y"}}[id.Subject]
			if got := listedRaw(t, Tools, postID(g, id, "tools/list", "")); !slices.Equal(got, want) {
				t.Errorf("%s sees %v, want %v", id.Subject, got, want)
			}
		}
	}
	if w := postID(g, alice, "tools/call", `"name":"a_y"`); !strings.Contains(w.Body.String(), "Unknown tool: a_y") {
		t.Errorf("alice called bob's tool: %s", w.Body)
	}
	if w := postID(g, bob, "tools/call", `"name":"a_x"`); !strings.Contains(w.Body.String(), "Unknown tool: a_x") {
		t.Errorf("bob called alice's tool: %s", w.Body)
	}
	for _, id := range []resource.Identity{alice, bob} {
		if w := postID(g, id, "tools/call", `"name":"b_y"`); strings.Contains(w.Body.String(), `"error"`) {
			t.Errorf("%s is refused b's y, which no rule covers: %s", id.Subject, w.Body)
		}
	}
	listsBefore := countCalls(a, "tools/list")
	p.allow("alice", "tool x", "tool y")
	if w := postID(g, alice, "tools/call", `"name":"a_y"`); strings.Contains(w.Body.String(), `"error"`) {
		t.Errorf("alice, newly allowed y, is refused from the cached list: %s", w.Body)
	}
	if countCalls(a, "tools/list") != listsBefore {
		t.Error("the call fetched the list again: the decision must come from the cached whole list")
	}
	p.allow("alice")
	if got := listedRaw(t, Tools, postID(g, alice, "tools/list", "")); !slices.Equal(got, []string{"b_x", "b_y"}) {
		t.Errorf("alice, no longer allowed anything of a's, sees %v, want b's alone", got)
	}
	if w := postID(g, alice, "tools/call", `"name":"a_x"`); !strings.Contains(w.Body.String(), "Unknown tool: a_x") {
		t.Errorf("alice, no longer allowed x, called it: %s", w.Body)
	}
}

// listedRaw is listed of w's body.
func listedRaw(t *testing.T, k *Kind, w *httptest.ResponseRecorder) []string {
	t.Helper()
	return listed(t, k, decoded(t, w))
}

// countCalls counts the requests of method a has had.
func countCalls(a *fakeUpstream, method string) int {
	_, bodies := a.requests()
	n := 0
	for _, b := range bodies {
		if strings.Contains(b, `"method":"`+method+`"`) {
			n++
		}
	}
	return n
}
