package stdio

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/byward-dev/byward/internal/upstream/answer"
)

// The bridge marks the answers it writes for a process that did not answer or exited as byward's own
// (answer.WatchProxyAnswer), and never the process's own answer: the gateway reads no era from one
// (#1205). Each says why the request failed, for the audit (answer.WatchFailure, #1261). None is marked
// as not run: its process got it (#1373).
func TestTheBridgeMarksTheAnswersItWritesForASilentOrExitedProcessAsBywards(t *testing.T) {
	const legacyHold, legacyCrash = `{"jsonrpc":"2.0","id":5,"method":"hold"}`, `{"jsonrpc":"2.0","id":5,"method":"crash"}`
	silentInit := func(c *Config) { c.Command = []string{fakeBin, "-mcp", "-init=hold"} }
	for _, tc := range []struct {
		name    string
		modern  bool
		edit    func(*Config)
		body    string
		expires bool   // the process never answers it: the request timeout ends it
		failed  string // why, for an answer of byward's own; empty for the process's
	}{
		{name: "a 2025-11-25 initialize never answered", edit: silentInit, body: initialize, expires: true, failed: "upstream_timeout"},
		{name: "a 2025-11-25 request never answered", body: legacyHold, expires: true, failed: "upstream_timeout"},
		{name: "a 2025-11-25 request whose process exited", body: legacyCrash, failed: "upstream_exited"},
		{name: "a 2025-11-25 request answered", body: `{"jsonrpc":"2.0","id":5,"method":"echo","params":{"x":1}}`},
		{name: "a 2026-07-28 request never answered", modern: true, body: modernBody(`5`, "hold", "", ""), expires: true, failed: "upstream_timeout"},
		{name: "a 2026-07-28 request whose process exited", modern: true, body: modernBody(`5`, "crash", "", ""), failed: "upstream_exited"},
		{name: "a 2026-07-28 request answered", modern: true, body: modernBody(`5`, "echo", "", `"x":1`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, byward := answer.WatchProxyAnswer(context.Background())
			ctx, failure := answer.WatchFailure(ctx)
			ctx, notRun := answer.WatchNotRun(ctx)
			var b *bridgeHarness
			var r *http.Request
			if tc.modern {
				b = timed(newModernBridge(t, tc.edit))
				r = b.modernRequest(ctx, tc.body)
			} else {
				b = timed(newBridge(t, tc.edit))
				sid := ""
				if tc.body != initialize {
					sid = b.initialize(t, "alice")
				}
				r = b.request(ctx, http.MethodPost, "alice", sid, tc.body)
			}
			w := httptest.NewRecorder()
			done := make(chan struct{})
			go func() { defer close(done); b.bridge.ServeHTTP(w, r) }()
			if tc.expires {
				b.expire(t)
			}
			<-done
			if w.Code != http.StatusOK {
				t.Fatalf("answered %d %s, want 200", w.Code, w.Body)
			}
			if want := tc.failed != ""; byward() != want || failure() != tc.failed {
				t.Errorf("marked as byward's own: %v, failed as %q; want %v, %q; answer %s", byward(), failure(), want, tc.failed, w.Body)
			}
			if notRun() {
				t.Error("marked as not run, though its process got it")
			}
		})
	}
}

// A request whose stream can take no answer any more, as a parked gateway call's that nobody reads, is
// marked with its process's exit too (#1261): when the write that was waiting fails, and when its
// context ends before the session has ended its stream. A failed write says nothing of a process that
// still runs, and a process byward ended for the client's DELETE did not fail.
func TestARequestWhoseStreamIsUnreadIsMarkedAsExitedOnlyIfItsProcessExited(t *testing.T) {
	crash := func(t *testing.T, b *bridgeHarness, sid string) {
		readEvents(t, b.post(t, "alice", sid, `{"jsonrpc":"2.0","id":6,"method":"crash"}`)) // answered once the session has ended
	}
	// markEnded stands in for an exit seen by session.end that has not ended the streams yet: after a
	// real one, whether the request sees its stream's end or its context's first is chance.
	markEnded := func(_ *testing.T, b *bridgeHarness, sid string) {
		s := b.sessionOf(sid)
		s.mu.Lock()
		defer s.mu.Unlock()
		s.ended = true
	}
	for _, tc := range []struct {
		name   string
		during func(t *testing.T, b *bridgeHarness, sid string) // what happens while the write waits; nil for nothing
		fail   error                                            // of the waiting write; nil: it succeeds, and the request's context ends
		want   string
	}{
		{name: "its waiting write fails", during: crash, fail: errBrokenPipe, want: "upstream_exited"},
		{name: "its context ends", during: markEnded, want: "upstream_exited"},
		{name: "its waiting write fails while the process runs", fail: errBrokenPipe},
		{name: "its waiting write fails after a DELETE", during: func(t *testing.T, b *bridgeHarness, sid string) { b.endSession(t, sid) }, fail: errBrokenPipe},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBridge(t, nil)
			sid := b.initialize(t, "alice")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			ctx, failure := answer.WatchFailure(ctx)
			ctx, notRun := answer.WatchNotRun(ctx)
			w := newGatedWriter(2) // holds the write of the process's question
			w.fail = tc.fail
			done := make(chan struct{})
			go func() {
				defer close(done)
				b.bridge.ServeHTTP(w, b.request(ctx, http.MethodPost, "alice", sid, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"elicit","arguments":{}}}`))
			}()
			<-w.blocked
			if tc.during != nil {
				tc.during(t, b, sid)
			}
			if tc.fail == nil {
				cancel()
			}
			w.open()
			<-done
			if got := failure(); got != tc.want {
				t.Errorf("failed as %q, want %q", got, tc.want)
			}
			if notRun() {
				t.Error("marked as not run, though its process got it")
			}
		})
	}
}

// A 2026-07-28 client that stops reading while its process runs is no exit either.
func TestAModernWriteThatFailsWhileItsProcessRunsIsNoExit(t *testing.T) {
	b := newModernBridge(t, nil)
	ctx, failure := answer.WatchFailure(t.Context())
	w := newGatedWriter(2) // the headers, then the answer
	w.fail = errBrokenPipe
	w.open()
	b.bridge.ServeHTTP(w, b.modernRequest(ctx, modernBody(`5`, "echo", "", "")))
	if got := failure(); got != "" {
		t.Errorf("failed as %q, want none", got)
	}
}
