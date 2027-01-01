package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// lateList is an upstream that answers a tools/list slowly: its answer is made, then what late was given runs,
// then the answer is sent. So a change made meanwhile is not in the answer.
type lateList struct {
	*fakeUpstream
	lateMu sync.Mutex
	during func()
	lists  int
}

// late has during run while the next tools/list is answered.
func (l *lateList) late(during func()) {
	l.lateMu.Lock()
	defer l.lateMu.Unlock()
	l.during = during
}

// listed is how many tools/list l got.
func (l *lateList) listed() int {
	l.lateMu.Lock()
	defer l.lateMu.Unlock()
	return l.lists
}

func (l *lateList) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(body))
	var m struct{ Method string }
	_ = json.Unmarshal(body, &m)
	if m.Method != "tools/list" {
		l.fakeUpstream.ServeHTTP(w, r)
		return
	}
	l.lateMu.Lock()
	l.lists++
	during := l.during
	l.during = nil
	l.lateMu.Unlock()
	rec := httptest.NewRecorder()
	l.fakeUpstream.ServeHTTP(rec, r)
	if during != nil {
		during()
	}
	maps.Copy(w.Header(), rec.Header())
	w.WriteHeader(rec.Code)
	_, _ = w.Write(rec.Body.Bytes())
}

// set makes l serve tools from now on, and answer again if it was down.
func (l *lateList) set(tools ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.tools, l.down = tools, false
}

// lateGateway is a gateway over a and b, whose lists can come late.
func lateGateway(t *testing.T, b *lateList) *Gateway {
	t.Helper()
	g, _ := newGateway(t, time.Now, &fakeUpstream{name: "a", tools: []string{"x"}}) // one upstream: b, with its own handler, is set next
	setUpstreams(g, g.c.Upstreams[0], Upstream{Name: "b", Handler: b})
	return g
}

// checkNoFetches fails t if g still counts a list as being fetched: it would be kept for ever.
func checkNoFetches(t *testing.T, g *Gateway) {
	t.Helper()
	g.lists.mu.Lock()
	defer g.lists.mu.Unlock()
	if n := len(g.lists.fetching); n != 0 {
		t.Errorf("%d lists still count as being fetched, want none", n)
	}
}

// A list asked for before a change, and answered after it, is not what later calls are decided from (#1413),
// whichever replica heard the change, and also when the client listed again meanwhile.
func TestAListAskedForBeforeAChangeIsNotServedAfterIt(t *testing.T) {
	const alice = "user\x00alice"
	heard := func(g *Gateway) { g.states["b"].heard(alice, Tools) }
	published := func(g *Gateway) { g.changed(alice, "b", Tools) } // as Follow applies another replica's
	for _, c := range []struct {
		name    string
		changed func(*Gateway)
		again   bool // the client lists again after the change
		down    bool // the late answer is a failure
	}{
		{"heard here", heard, false, false},
		{"heard here, and listed again", heard, true, false},
		{"heard by another replica", published, false, false},
		{"heard by another replica, and listed again", published, true, false},
		{"every caller's", func(g *Gateway) { g.changed("", "b", Tools) }, false, false},
		{"a late failure", heard, false, true},
		{"a late failure, and listed again", heard, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := &lateList{fakeUpstream: &fakeUpstream{name: "b", tools: []string{"old"}, down: c.down}}
			g := lateGateway(t, b)
			b.late(func() {
				b.set("new")
				c.changed(g)
				if c.again {
					postAs(g, "user", "alice", "tools/list", "", time.Time{})
				}
			})
			if got := callText(callResult(g, "alice", "b_old", time.Time{})); !c.down && got != "b:old:" {
				t.Errorf("the call whose list came late: %q, want b's answer", got)
			}
			for range 2 {
				if got := callText(callResult(g, "alice", "b_new", time.Time{})); got != "b:new:" {
					t.Errorf("a call to the new tool after the change: %q, want b's answer", got)
				}
			}
			want := 2 // the late one, and one anew at the next call
			if c.again {
				want = 3
			}
			if n := b.listed(); n != want {
				t.Errorf("b was listed %d times, want %d", n, want)
			}
			checkNoFetches(t, g)
		})
	}
}

// A change to another list does not have a list that is being fetched fetched again: another caller's change
// costs this caller nothing (#1413).
func TestAChangeToAnotherListLeavesARunningFetchCached(t *testing.T) {
	for _, c := range []struct {
		name, caller, upstream string
		kind                   *Kind
	}{
		{"another caller's", "user\x00bob", "b", Tools},
		{"another upstream's", "user\x00alice", "a", Tools},
		{"another kind's", "user\x00alice", "b", Prompts},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := &lateList{fakeUpstream: &fakeUpstream{name: "b", tools: []string{"y"}}}
			g := lateGateway(t, b)
			b.late(func() { g.changed(c.caller, c.upstream, c.kind) })
			for range 2 {
				if got := callText(callResult(g, "alice", "b_y", time.Time{})); got != "b:y:" {
					t.Errorf("a call: %q, want b's answer", got)
				}
			}
			if n := b.listed(); n != 1 {
				t.Errorf("b was listed %d times, want once: the list is cached", n)
			}
		})
	}
}

// The same holds for a list a background retry fetched: a change that came while it ran has the list
// fetched anew at the next call (#1413).
func TestARetrysListAskedForBeforeAChangeIsNotServedAfterIt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := &lateList{fakeUpstream: &fakeUpstream{name: "b", down: true}}
		g := lateGateway(t, b)
		lifetime, end := context.WithCancel(t.Context())
		defer end()
		g.c.RetryFirst, g.c.Lifetime = time.Second, lifetime
		postAs(g, "user", "alice", "tools/list", "", time.Time{})
		b.set("old")
		b.late(func() {
			b.set("new")
			g.changed("user\x00alice", "b", Tools)
		})
		time.Sleep(time.Second)
		synctest.Wait()
		if n := b.listed(); n != 2 {
			t.Fatalf("b was listed %d times, want 2: the client's and the retry's", n)
		}
		checkNoFetches(t, g)
		if got := callText(callResult(g, "alice", "b_new", time.Time{})); got != "b:new:" {
			t.Errorf("a call to the new tool after the retry: %q, want b's answer", got)
		}
	})
}
