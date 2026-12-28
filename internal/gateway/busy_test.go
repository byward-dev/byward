package gateway

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/testutil/fakeclock"
	"github.com/byward-dev/byward/internal/testutil/fakelegacy"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// Only byward's own cap, through answer.Busy, leaves an upstream out as busy (#1053). An upstream
// that answers the same 503 with Retry-After itself is unavailable: the reason never comes from what
// the upstream sends.
func TestOnlyBywardsOwnCapLeavesAnUpstreamOutAsBusy(t *testing.T) {
	for name, c := range map[string]struct {
		refuse func(w http.ResponseWriter, r *http.Request)
		want   string
	}{
		"byward's cap refused it": {func(w http.ResponseWriter, r *http.Request) { answer.Busy(w, r, "1") }, "a: " + OmittedBusy},
		"the upstream's own 503": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "upstream busy", http.StatusServiceUnavailable)
		}, "a: " + OmittedUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			g, ev := newGateway(t, time.Now)
			setUpstreams(g, Upstream{Name: "a", Handler: http.HandlerFunc(c.refuse)})
			post(g, "tools/list", "", time.Time{})
			ev.mu.Lock()
			defer ev.mu.Unlock()
			if !slices.Equal(ev.omitted, []string{c.want}) {
				t.Fatalf("omitted %v, want %s", ev.omitted, c.want)
			}
		})
	}
}

// A call that byward's own cap stops at the session it must open first, at a 2025-11-25 upstream, is
// busy too: the cap refused the call, whichever of its requests it met (#1252).
func TestBywardsCapOnTheInitializeOfACallFailsItAsBusy(t *testing.T) {
	clock := fakeclock.New(time.Now())
	l := &fakelegacy.Upstream{}
	var full atomic.Bool
	g, ev := legacyUpGatewayEvents(t, clock, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		if full.Load() && strings.Contains(string(body), `"initialize"`) {
			answer.Busy(w, r, "1")
			return
		}
		l.ServeHTTP(w, r)
	}), withParks(t, clock))
	served(g, "tid:oid", Tools.list, "")
	full.Store(true)
	out := served(g, "tid:oid", Tools.call, `"name":"l_x"`, elicits(`{}`)) // a client that elicits needs a session of its own
	if failed := ev.recorded(&ev.failed); !slices.Equal(failed, []string{"tool " + FailedBusy}) {
		t.Errorf("Failed was told %q, want [tool %s]; the call got %v", failed, FailedBusy, out)
	}
}

// An upstream's own answer to a call is no failure to reach it, a JSON-RPC error included: Failed is
// told nothing (#1252).
func TestAnUpstreamsOwnErrorAnswerIsNoFailedCall(t *testing.T) {
	g, ev := newGateway(t, time.Now)
	up := &fakeUpstream{name: "a", tools: []string{"x"}}
	setUpstreams(g, Upstream{Name: "a", Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Mcp-Method") == Tools.call {
			body, _ := io.ReadAll(r.Body)
			var req struct{ ID json.RawMessage }
			_ = json.Unmarshal(body, &req)
			rpcError(w, http.StatusOK, req.ID, -32603, "the tool failed")
			return
		}
		up.ServeHTTP(w, r)
	})})
	_, out := post(g, Tools.call, `"name":"a_x"`, time.Time{})
	e, _ := out["error"].(map[string]any)
	if failed := ev.recorded(&ev.failed); e["code"] != float64(-32603) || len(failed) != 0 {
		t.Errorf("answered %v, and Failed was told %q; want the upstream's own error and nothing", out, failed)
	}
}

// A call answered unavailable is busy only when byward's own cap refused it, or the list its upstream
// was left out for (#1252); an upstream's own 503 is upstream_unavailable, as for a list.
func TestOnlyBywardsOwnCapFailsACallAsBusy(t *testing.T) {
	// The refusals of TestOnlyBywardsOwnCapLeavesAnUpstreamOutAsBusy (a 2nd copy).
	ownCap := func(w http.ResponseWriter, r *http.Request) { answer.Busy(w, r, "1") }
	upstreams503 := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "upstream busy", http.StatusServiceUnavailable)
	}
	for _, c := range []struct {
		name   string
		refuse http.HandlerFunc
		list   bool // the refusal starts with a list, which leaves the upstream out before the call
		want   string
	}{
		{"byward's cap refused the call", ownCap, false, FailedBusy},
		{"byward's cap refused the list before it", ownCap, true, FailedBusy},
		{"the upstream's own 503", upstreams503, false, FailedUnavailable},
		{"the upstream's own 503 to the list before it", upstreams503, true, FailedUnavailable},
	} {
		t.Run(c.name, func(t *testing.T) {
			g, ev := newGateway(t, time.Now)
			var refusing atomic.Bool
			var calls atomic.Int32
			up := &fakeUpstream{name: "a", tools: []string{"x"}}
			setUpstreams(g, Upstream{Name: "a", Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Mcp-Method") == Tools.call {
					calls.Add(1)
				}
				if refusing.Load() {
					c.refuse(w, r)
					return
				}
				up.ServeHTTP(w, r)
			})})
			post(g, Tools.list, "", time.Time{}) // a's last good list
			refusing.Store(true)
			wantCalls := int32(1)
			if c.list {
				post(g, Tools.list, "", time.Time{})
				wantCalls = 0
			}
			post(g, Tools.call, `"name":"a_x"`, time.Time{})
			if failed := ev.recorded(&ev.failed); !slices.Equal(failed, []string{"tool " + c.want}) || calls.Load() != wantCalls {
				t.Errorf("Failed was told %q after %d calls sent, want [tool %s] after %d", failed, calls.Load(), c.want, wantCalls)
			}
		})
	}
}

// A list whose 2025-11-25 initialize the upstream failed is unavailable even when byward's own cap
// refuses the DELETE that ends the session: that refusal is not why the list failed.
func TestAListTheUpstreamFailedIsUnavailableWhenItsSessionsEndIsRefusedAsBusy(t *testing.T) {
	fl := &fakelegacy.Upstream{Version: "2025-06-18"}
	var refused atomic.Int32
	g, ev := legacyUpGatewayEvents(t, fakeclock.New(time.Now()), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			refused.Add(1)
			answer.Busy(w, r, "1")
			return
		}
		fl.ServeHTTP(w, r)
	}))
	post(g, "tools/list", "", time.Time{})
	if n := refused.Load(); n != 1 {
		t.Fatalf("%d session DELETEs refused, want 1", n)
	}
	ev.mu.Lock()
	defer ev.mu.Unlock()
	if !slices.Equal(ev.omitted, []string{"l: " + OmittedUnavailable}) {
		t.Fatalf("omitted %v, want l: %s", ev.omitted, OmittedUnavailable)
	}
}
