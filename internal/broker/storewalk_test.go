package broker

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/testutil/lifecycle"
	"github.com/byward-dev/byward/internal/testutil/logsink"
	"github.com/byward-dev/byward/internal/token"
)

// detachedRule is how a request answers when it ends right before a store call that runs detached
// from it, on a context without its end (detached, or the callback's finish), so the call goes on.
type detachedRule int

const (
	// answersAsLive: the request goes on as a live one would, and answers with the same status,
	// failure logs and audit events: a revocation's misuse refusal, a redemption's tokens.
	answersAsLive detachedRule = iota + 1
	// landsThenEnded: the call lands, and the request is answered by how it ended, with no failure
	// logged and the live run's audit events: a revocation that landed is audited (/revoke).
	landsThenEnded
)

// detachedCall names a store call that runs detached: the path's name in the walk, the store method,
// and the ending it is met under.
type detachedCall struct {
	path, method string
	ending       lifecycle.Ending
}

// storeWalk walks every store call each path makes, for one ending (#714). rules are the detached
// calls the walk may meet, each with how its request answers; met records the ones it met.
type storeWalk struct {
	end    lifecycle.Ended
	live   map[string]int // by path: the status its live run answers
	rules  map[detachedCall]detachedRule
	landed map[string]func(t *testing.T, e *env) // by path: what a landsThenEnded call leaves in the store
	met    map[detachedCall]bool
}

// walk serves the request ready makes once live, recording its store calls in order, then once per
// call i, ended (as w.end does) right after call i-1, by a store hook, never a timer. A call i on the
// request's own context fails with the ending's error, as on a SQL store, and the request must be
// answered by how it ended, with nothing logged as a failure or audited; so must a request that
// stopped before call i. A call i that runs on a live context though its request ended is detached:
// its rule decides the answer, and a detached call with no rule fails the walk.
func (w *storeWalk) walk(t *testing.T, path string, ready func(*testing.T) (*env, *http.Request)) {
	e, r := ready(t)
	var calls []string
	e.st.OnCall(func(method string, _ context.Context) { calls = append(calls, method) })
	lm, am := e.marks()
	liveW := e.serveIn(context.Background(), r)
	e.st.OnCall(nil)
	live := e.answered(t, liveW, lm, am)
	if want, ok := w.live[path]; !ok || live.status != want {
		t.Fatalf("%s answered %d live, want %d (0: the walk has no live status for it)", path, live.status, want)
	}
	if len(calls) == 0 {
		t.Fatalf("%s made no store call", path)
	}
	for i := range calls {
		t.Run(fmt.Sprintf("ended before call %d of %d, %s", i+1, len(calls), calls[i]), func(t *testing.T) {
			e, r := ready(t)
			ctx, stop := w.end.Start(context.Background())
			defer stop()
			if i == 0 {
				stop()
			}
			var made []string
			var detached bool
			e.st.OnCall(func(method string, call context.Context) {
				made = append(made, method)
				switch n := len(made); {
				case n < i+1 && method != calls[n-1]:
					t.Errorf("call %d is %s, not %s as live: the path's calls are not the same each run", n, method, calls[n-1])
				case n == i:
					stop() // the request ends right after call i-1, before call i
				case n == i+1:
					detached = call.Err() == nil
					if method != calls[i] {
						t.Errorf("call %d is %s, not %s as live", n, method, calls[i])
					}
				}
			})
			lm, am := e.marks()
			got := e.serveIn(ctx, r)
			e.st.OnCall(nil)
			if !detached {
				e.endedAnswer(t, w.end, got, lm, am)
				return
			}
			key := detachedCall{path, calls[i], w.end.Ending}
			w.met[key] = true
			switch w.rules[key] {
			case answersAsLive:
				e.pinned(t, got, lm, am, live)
				if g, l := shapeOf(t, got), shapeOf(t, liveW); g != l {
					t.Errorf("answered %s; the live run answered %s", g, l)
				}
			case landsThenEnded:
				w.end.Answered(t, got)
				e.pinned(t, got, lm, am, brokerCell{status: w.end.Status, body: w.end.Body, audit: live.audit})
				w.landed[path](t, e)
			default:
				t.Errorf("%s runs detached from its ended request, and no rule says how the request answers then: add it to the walk's rules", calls[i])
			}
		})
	}
}

// stale fails t for each rule of the walk's ending it never met: a detached call that is gone, or
// that now runs on its request's own context.
func (w *storeWalk) stale(t *testing.T) {
	for k := range w.rules {
		if k.ending == w.end.Ending && !w.met[k] {
			t.Errorf("%s at %s never ran detached from its ended request: it is gone or runs on the request's own context", k.method, k.path)
		}
	}
}

// shapeOf is what w answers, with the values that differ each run masked: a redirect's target and its
// query, or a JSON body. A code or a token is shown by its kind (its token prefix), and an error's
// request reference is left out.
func shapeOf(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	if loc := w.Header().Get("Location"); loc != "" {
		u, err := url.Parse(loc)
		if err != nil {
			t.Fatalf("Location %q: %v", loc, err)
		}
		q := map[string]any{}
		for k, v := range u.Query() {
			q[k] = v[0]
		}
		return "a redirect to " + u.Scheme + "://" + u.Host + u.Path + " with " + stableValues(q)
	}
	var body map[string]any
	if json.Unmarshal(w.Body.Bytes(), &body) == nil {
		return "a JSON body with " + stableValues(body)
	}
	return "a body that is no JSON object"
}

// variesEachRun are the answer fields whose values are new on each run: a code or a token, shown by
// its kind, the token package's prefix it starts with.
var variesEachRun = map[string]bool{"code": true, "access_token": true, "refresh_token": true}

// reference is the request reference an error description ends with.
var reference = regexp.MustCompile(` ?\(reference [^)]*\)`)

// stableValues lists m's fields in order, each with its value, but a value that varies each run.
func stableValues(m map[string]any) string {
	var out []string
	for _, k := range slices.Sorted(maps.Keys(m)) {
		v := fmt.Sprint(m[k])
		switch {
		case variesEachRun[k]:
			kind := ""
			for _, p := range []string{token.AccessPrefix, token.CodePrefix, token.RefreshPrefix} {
				if strings.HasPrefix(v, p) {
					kind = p
				}
			}
			v = kind + "…"
		case k == "error_description":
			v = reference.ReplaceAllString(v, "")
		}
		out = append(out, k+"="+v)
	}
	return strings.Join(out, ", ")
}

// answered is w's answer as a brokerCell: its status, and the failure logs and audit events since
// the marks.
func (e *env) answered(t *testing.T, w *httptest.ResponseRecorder, logMark, auditMark int) brokerCell {
	t.Helper()
	c := brokerCell{status: w.Code}
	for _, rec := range logsink.Records[map[string]any](t, e.logs.String()[logMark:]) {
		if rec["level"] == "WARN" || rec["level"] == "ERROR" {
			c.warns = append(c.warns, rec["msg"].(string))
		}
	}
	for _, rec := range logsink.Records[map[string]any](t, e.audit.String()[auditMark:]) {
		c.audit = append(c.audit, fmt.Sprint(rec["event"], " ", rec["outcome"]))
	}
	return c
}
