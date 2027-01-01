package gateway

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/mcpmessage"
	"github.com/byward-dev/byward/internal/testutil/fakeclock"
	"github.com/byward-dev/byward/internal/testutil/fakelegacy"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// toldRan is what the answer to a call of k that may have run says: a prompt or resource is only read,
// so its client is told to try again.
func toldRan(k *Kind) string {
	if k == Tools {
		return "the call may have run: check before calling again."
	}
	return "try again later."
}

// A call its upstream fails is answered as one that may have run, unless the upstream is known not to
// have run it (answer.MarkNotRun): a tool may act, so calling it again may act twice (#1373). A prompt
// or resource is only read, so its client is told to try again either way. Failed is told the same
// reason as before.
func TestAFailedToolCallSaysItMayHaveRunUnlessItsUpstreamDidNotRunIt(t *testing.T) {
	status := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
	}
	for _, c := range []struct {
		name       string
		fail       http.HandlerFunc // answers the call
		mayHaveRun bool
		reason     string
	}{
		{"it breaks off", func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }, true, FailedUnavailable},
		{"it answers HTTP 500", status(http.StatusInternalServerError), true, FailedUnavailable},
		{"it answers no JSON-RPC response", status(http.StatusOK), true, FailedUnavailable},
		{"its answer is over the bound", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(make([]byte, 1<<20+1)) }, true, FailedUnavailable},
		{"it was not sent", func(w http.ResponseWriter, r *http.Request) {
			answer.MarkNotRun(r.Context())
			w.WriteHeader(http.StatusBadGateway)
		}, false, FailedUnavailable},
		{"byward's own cap refused it", func(w http.ResponseWriter, r *http.Request) { answer.Busy(w, r, "1") }, false, FailedBusy},
	} {
		for _, v := range []struct {
			k      *Kind
			legacy bool // a 2025-11-25 upstream, whose calls go another way; tools are enough, as the kind picks only the text
		}{{Tools, false}, {Prompts, false}, {Resources, false}, {Tools, true}} {
			k := v.k
			t.Run(fmt.Sprintf("%s/%s/2025-11-25 %t", c.name, k.Noun, v.legacy), func(t *testing.T) {
				var up http.Handler = &fakeUpstream{name: "b", tools: []string{"x"}, prompts: []string{"x"}, uris: []string{"x:x"}}
				if v.legacy {
					up = &fakelegacy.Upstream{}
				}
				g, ev := newGateway(t, time.Now)
				cfg := g.c
				cfg.Upstreams = []Upstream{{Name: "b", Handler: bywardAnswers(up, func(w http.ResponseWriter, r *http.Request, body []byte) bool {
					call := bytes.Contains(body, []byte(`"`+k.call+`"`))
					if call {
						c.fail(w, r)
					}
					return call
				})}}
				g = New(cfg)
				want := "The upstream b is temporarily unavailable; try again later."
				if c.mayHaveRun {
					want = "The upstream b is temporarily unavailable; " + toldRan(k)
				}
				if got := calledOnB(t, g, k); !strings.Contains(got, want) {
					t.Errorf("answered %s, want %q", got, want)
				}
				if failed := ev.recorded(&ev.failed); len(failed) != 1 || failed[0] != k.Noun+" "+c.reason {
					t.Errorf("Failed was told %q, want [%s %s]", failed, k.Noun, c.reason)
				}
			})
		}
	}
}

// calledOnB is the answer, as JSON, to a call of b's x of k, listed first. Each of steps runs between.
func calledOnB(t *testing.T, g *Gateway, k *Kind, steps ...func()) string {
	t.Helper()
	post(g, k.list, "", time.Time{})
	for _, step := range steps {
		step()
	}
	name := "b_x"
	if k == Resources {
		name = "b+x:x"
	}
	_, out := post(g, k.call, `"`+k.key()+`":"`+name+`"`, time.Time{})
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A tools/call that byward must do something for first, and that fails at it, was not sent: the
// upstream's era could not be probed, or no 2025-11-25 session could be opened for it. One a
// 2025-11-25 upstream breaks off may have run; one it answers 404 for, as in a session it ended, did
// not (2025-11-25 transport), also when it ends the session opened again for it (#1373).
func TestAToolCallA20251125UpstreamFailsSaysWhetherItMayHaveRun(t *testing.T) {
	asVersion := func(l *fakelegacy.Upstream) { // it answers the next initialize as a 2026-07-28 server does
		l.Init = func(w http.ResponseWriter, id json.RawMessage) {
			writeJSON(w, http.StatusOK, answer.Error(id, mcpmessage.CodeMethodNotFound, "Method not found"))
		}
	}
	for _, c := range []struct {
		name       string
		fails      func(l *fakelegacy.Upstream) // set once its tools are listed
		again      bool                         // the call gets 404, and byward's own cap refuses it when it is sent again
		mayHaveRun bool
	}{
		{"its era cannot be probed", func(l *fakelegacy.Upstream) {
			l.Probe = func(w http.ResponseWriter) { w.WriteHeader(http.StatusBadGateway) }
		}, false, false},
		{"its session has ended and no other opens", func(l *fakelegacy.Upstream) {
			l.Always = true
			l.Init = func(w http.ResponseWriter, _ json.RawMessage) { w.WriteHeader(http.StatusBadGateway) }
		}, false, false},
		{"it ends the reopened session too", func(l *fakelegacy.Upstream) { l.Always = true }, false, false},
		{"it ends its session and byward's cap refuses the call sent again", func(*fakelegacy.Upstream) {}, true, false},
		{"it ends its session and byward's cap refuses the call sent again as 2026-07-28", asVersion, true, false},
		{"it breaks the call off", func(l *fakelegacy.Upstream) {
			l.Ask, l.Working = "sampling/createMessage", func() { panic(http.ErrAbortHandler) } // byward refuses what it asks, then it works
		}, false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			clk := fakeclock.New(time.Now())
			l := &fakelegacy.Upstream{}
			g, _ := newGateway(t, clk.Now)
			cfg := g.c
			sent := 0
			u := Upstream{Name: "b", URL: "https://b.example.com/mcp", Handler: bywardAnswers(l, func(w http.ResponseWriter, r *http.Request, body []byte) bool {
				if !c.again || !bytes.Contains(body, []byte(`"tools/call"`)) {
					return false
				}
				if sent++; sent == 1 {
					w.WriteHeader(http.StatusNotFound)
				} else {
					answer.Busy(w, r, "1")
				}
				return true
			})}
			cfg.EraFor, cfg.Upstreams = time.Second, []Upstream{u}
			g = New(cfg)
			got := calledOnB(t, g, Tools, func() {
				clk.Advance(2 * time.Second) // past the era verdict, within the list's CacheFor
				l.Lock()
				defer l.Unlock()
				c.fails(l)
			})
			if c.again && sent != 2 {
				t.Errorf("the call was sent %d times, want 2", sent)
			}
			want := "The upstream b is temporarily unavailable; try again later."
			if c.mayHaveRun {
				want = "The upstream b is temporarily unavailable; " + toldRan(Tools)
			}
			if !strings.Contains(got, want) {
				t.Errorf("answered %s, want %q", got, want)
			}
		})
	}
}
