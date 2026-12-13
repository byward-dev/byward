package logging

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/shutdown"
)

// recorded is what one Observe call recorded, and whether it recorded at all.
type recorded struct {
	status int
	cut    CutOff
	called int
}

func (r *recorded) record(status int, cut CutOff) {
	r.status, r.cut, r.called = status, cut, r.called+1
}

// observe serves req with h through Observe and returns what it recorded and what panicked out of it.
func observe(req *http.Request, h http.HandlerFunc) (rec recorded, panicked any) {
	defer func() { panicked = recover() }()
	Observe(httptest.NewRecorder(), req, h, rec.record)
	return rec, nil
}

// The handlers a request can meet: one that answers, one whose stream its upstream breaks off (as
// ReverseProxy aborts it), and one that ends its stream by returning.
func accepted(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusAccepted) }

func streamThenAbort(w http.ResponseWriter, _ *http.Request) {
	_, _ = w.Write([]byte("data: one\n\n"))
	panic(http.ErrAbortHandler)
}

func streamThenEnd(w http.ResponseWriter, r *http.Request) {
	_, _ = w.Write([]byte("data: one\n\n"))
	StreamEnded(r.Context())
}

// A response cut off after its headers is recorded with the status it sent and why, then the abort
// goes on to the server; a response that ends is recorded with no cause (#533).
func TestObserveRecordsTheStatusSentAndWhyAResponseWasCutOff(t *testing.T) {
	live := func() *http.Request { return httptest.NewRequest(http.MethodGet, "/mcp", nil) }
	clientGone := func() *http.Request {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		return live().WithContext(ctx)
	}
	shuttingDown := func() *http.Request {
		ctx, shutDown := shutdown.WithCancel(context.Background())
		shutDown()
		return live().WithContext(ctx)
	}
	pastDeadline := func() *http.Request {
		ctx, cancel := context.WithDeadline(context.Background(), time.Unix(0, 0))
		t.Cleanup(cancel)
		return live().WithContext(ctx)
	}
	var markedTwice struct {
		req      *http.Request
		shutDown func()
	}
	{
		ctx, shutDown := shutdown.WithCancel(context.Background())
		t.Cleanup(shutDown)
		markedTwice.req, markedTwice.shutDown = live().WithContext(ctx), shutDown
	}
	for _, tc := range []struct {
		name    string
		req     *http.Request
		handler http.HandlerFunc
		status  int
		cut     CutOff
		aborted bool
	}{
		{"a response that ends", live(), accepted, http.StatusAccepted, "", false},
		{"a response that ends after its client left", clientGone(), accepted, http.StatusAccepted, "", false},
		{"its upstream broke off", live(), streamThenAbort, http.StatusOK, UpstreamAborted, true},
		{"its MCP client went away", clientGone(), streamThenAbort, http.StatusOK, ClientClosed, true},
		{"the proxy shut down", shuttingDown(), streamThenAbort, http.StatusOK, ShutDown, true},
		// Neither the proxy nor its client ended a request past a deadline, as shutdown tells them apart.
		{"its upstream broke off, the request past a deadline", pastDeadline(), streamThenAbort, http.StatusOK, UpstreamAborted, true},
		{"its upstream broke off after a 500", live(), func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			panic(http.ErrAbortHandler)
		}, http.StatusInternalServerError, UpstreamAborted, true},
		{"a stream its handler ends after its client left", clientGone(), streamThenEnd, http.StatusOK, ClientClosed, false},
		{"a stream its handler ends at shutdown", shuttingDown(), streamThenEnd, http.StatusOK, ShutDown, false},
		{"a stream its handler ends, its request still live (as after a failed write)", live(), streamThenEnd, http.StatusOK, ClientClosed, false},
		{"a stream marked cut off twice keeps its first cause", markedTwice.req, func(w http.ResponseWriter, r *http.Request) {
			streamThenEnd(w, r) // a failed write, its request still live
			markedTwice.shutDown()
			StreamEnded(r.Context())
		}, http.StatusOK, ClientClosed, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec, p := observe(tc.req, tc.handler)
			if rec.called != 1 || rec.status != tc.status || rec.cut != tc.cut {
				t.Errorf("recorded %d times, status %d, cut %q; want once, %d, %q", rec.called, rec.status, rec.cut, tc.status, tc.cut)
			}
			if aborted := p == http.ErrAbortHandler; aborted != tc.aborted || (p != nil && !aborted) { //nolint:errorlint // sentinel compared as net/http does
				t.Errorf("panic %v; want http.ErrAbortHandler: %v", p, tc.aborted)
			}
		})
	}
}

// Any other panic, a bug's, is recorded once with the status the server's recoverer answers it with
// (500, or the status already sent), uncut, and goes on as it was: a wrapper inside the recoverer,
// the audit stream's, still records its request (#773). A handler that ends with runtime.Goexit (a
// test's t.FailNow) neither records nor panics.
func TestObserveRecordsOtherPanicsAsTheRecovererAnswersThemAndLeavesGoexitAlone(t *testing.T) {
	for name, tc := range map[string]struct {
		h      http.HandlerFunc
		status int
	}{
		"before the headers": {func(http.ResponseWriter, *http.Request) { panic("boom") }, http.StatusInternalServerError},
		"after the headers":  {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusAccepted); panic("boom") }, http.StatusAccepted},
	} {
		rec, p := observe(httptest.NewRequest(http.MethodGet, "/", nil), tc.h)
		if p != "boom" || rec.called != 1 || rec.status != tc.status || rec.cut != "" {
			t.Errorf("%s: panic %v, recorded %d times with %d %q; want the panic %q, recorded once with %d", name, p, rec.called, rec.status, rec.cut, "boom", tc.status)
		}
	}
	done := make(chan recorded)
	go func() {
		var rec recorded
		defer func() { done <- rec }()
		defer func() {
			if p := recover(); p != nil {
				t.Errorf("Goexit turned into the panic %v", p)
			}
		}()
		Observe(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil),
			http.HandlerFunc(func(http.ResponseWriter, *http.Request) { runtime.Goexit() }), rec.record)
	}()
	if rec := <-done; rec.called != 0 {
		t.Errorf("recorded %d times for a handler that called runtime.Goexit; want none", rec.called)
	}
}

// Wrappers nested around one request record the same cause, even when the request ends between
// their records: the innermost decides it.
func TestNestedObserversRecordOneCause(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var outer, inner recorded
	func() {
		defer func() { _ = recover() }()
		Observe(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer cancel() // the client leaves after the inner record, before the outer one
			Observe(w, r, http.HandlerFunc(streamThenAbort), inner.record)
		}), outer.record)
	}()
	if inner.cut != UpstreamAborted || outer.cut != UpstreamAborted {
		t.Errorf("inner %q, outer %q; want both %q", inner.cut, outer.cut, UpstreamAborted)
	}
}

// A sub-request a handler makes on the way, under Detached, records its own cut-off: a sub-request's
// stream that ends cut off leaves the request that made it with none (ADR-0036 §17, P5-3).
func TestADetachedSubRequestRecordsItsOwnCutOffNeverItsParents(t *testing.T) {
	var parent, sub recorded
	Observe(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/", nil), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		Observe(httptest.NewRecorder(), r.WithContext(Detached(r.Context())), http.HandlerFunc(streamThenEnd), sub.record)
		w.WriteHeader(http.StatusOK)
	}), parent.record)
	if sub.cut != ClientClosed || parent.cut != "" || parent.status != http.StatusOK {
		t.Errorf("sub-request %q, parent %q %d; want %q, and none with 200", sub.cut, parent.cut, parent.status, ClientClosed)
	}
}

// Sub-requests that end together, as at shutdown, each record one cause, with no data race on the
// request they share: detached or not (P5-3; run with -race).
func TestSubRequestsThatEndTogetherRecordOneCauseEach(t *testing.T) {
	for _, detach := range []bool{true, false} {
		ctx, cancel := context.WithCancel(context.Background())
		var wg sync.WaitGroup
		firsts, subs := make([]recorded, 16), make([]recorded, 16)
		var parent recorded
		Observe(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/", nil).WithContext(ctx), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := make(chan struct{})
			for i := range subs {
				wg.Add(1)
				go func() {
					defer wg.Done()
					sr := r
					if detach {
						sr = r.WithContext(Detached(r.Context()))
					}
					<-start
					firsts[i], _ = observe(sr, func(w http.ResponseWriter, r *http.Request) {
						if i%2 == 0 {
							streamThenEnd(w, r)
							return
						}
						streamThenAbort(w, r)
					})
					subs[i], _ = observe(sr, accepted) // a second record over the same context
				}()
			}
			close(start)
			wg.Wait()
		}), parent.record)
		cancel()
		if parent.called != 1 {
			t.Errorf("detached %v: the parent recorded %d times", detach, parent.called)
		}
		if !detach {
			continue
		}
		if parent.cut != "" {
			t.Errorf("detached sub-requests set the parent's cut-off: %q", parent.cut)
		}
		for i := range subs {
			want := ClientClosed
			if i%2 == 1 {
				want = UpstreamAborted
			}
			if firsts[i].called != 1 || firsts[i].cut != want || subs[i].called != 1 || subs[i].cut != "" || subs[i].status != http.StatusAccepted {
				t.Errorf("detached sub-request %d recorded %+v then %+v; want its own %q once, then 202 with none", i, firsts[i], subs[i], want)
			}
		}
	}
}

// The request line of a response cut off after its headers has the status it sent and why, as
// error_type; every other request line has no error_type at all (#533).
func TestARequestLineHasAnErrorTypeOnlyForAResponseCutOff(t *testing.T) {
	for _, tc := range []struct {
		name      string
		handler   http.HandlerFunc
		status    float64
		errorType any // the request line's error_type, as JSON decodes it; nil for none
	}{
		{"a response that ends", accepted, http.StatusAccepted, nil},
		{"a stream its upstream broke off", streamThenAbort, http.StatusOK, string(UpstreamAborted)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			func() {
				defer func() { _ = recover() }() // a cut-off response's abort goes on to the server
				Middleware(New(&buf, "json"), tc.handler).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/mcp", nil))
			}()
			var line map[string]any
			if err := json.Unmarshal(buf.Bytes(), &line); err != nil {
				t.Fatalf("request line %q: %v", buf.String(), err)
			}
			if got, has := line["error_type"]; line["status"] != tc.status || got != tc.errorType || has != (tc.errorType != nil) {
				t.Errorf("request line %s; want status %v and error_type %v", buf.String(), tc.status, tc.errorType)
			}
		})
	}
}
