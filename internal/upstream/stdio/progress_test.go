//go:build linux || darwin

package stdio

import (
	"encoding/json"
	"strings"
	"testing"
)

// The legacy bridge relays ids and progress tokens unchanged, so a notifications/progress goes to
// the stream of the request that sent its token (#754), as the modern path's byToken does.

// quickCall is a request with no progress token that the upstream holds until a "release".
const quickCall = `{"jsonrpc":"2.0","id":1,"method":"hold"}`

// longBuild is a held request that asked for progress under the token "build".
const longBuild = `{"jsonrpc":"2.0","id":2,"method":"hold","params":{"_meta":{"progressToken":"build"}}}`

// progressFor makes the upstream send one notifications/progress with token as its progressToken
// (none when token is ""), then answer with id 3.
func progressFor(token string) string { return notificationFor(token, "") }

// notificationFor asks the fake upstream for one notification carrying token as its
// progressToken: method, or notifications/progress when method is "".
func notificationFor(token, method string) string {
	params := map[string]json.RawMessage{}
	if token != "" {
		params["token"] = json.RawMessage(token)
	}
	if method != "" {
		params["method"], _ = json.Marshal(method)
	}
	b, _ := json.Marshal(params)
	return `{"jsonrpc":"2.0","id":3,"method":"progressfor","params":` + string(b) + `}`
}

func TestLegacyProgressGoesToTheStreamOfTheRequestThatSentItsToken(t *testing.T) {
	b := timed(newBridge(t, nil))
	sid := b.initialize(t, "alice")
	quick := eventsOf(t, b.post(t, "alice", sid, quickCall))
	long := eventsOf(t, b.post(t, "alice", sid, longBuild))
	if got := readEvents(t, b.post(t, "alice", sid, progressFor(`"build"`))); len(got) != 1 || !strings.Contains(got[0], `"ok"`) {
		t.Fatalf("progressfor got %q, want only its own result", got)
	}
	if got, _ := long.next(); !strings.Contains(got, "notifications/progress") || !strings.Contains(got, `"progressToken":"build"`) {
		t.Fatalf("the build's first event is %s, want its progress", got)
	}
	// The quick call heard nothing, so its timer still runs and fires. (That the build's timer
	// stopped is the next test's.)
	b.expire(t)
	if got := quick.all(); len(got) != 1 || !strings.Contains(got[0], `"upstreamTimeout":true`) || !strings.Contains(got[0], `"id":1`) {
		t.Fatalf("the quick call's events are %q, want only its timeout answer", got)
	}
}

func TestALegacyRequestReportingProgressInTimeIsNotCutByTheRequestTimeout(t *testing.T) {
	b := timed(newBridge(t, nil))
	sid := b.initialize(t, "alice")
	// An older request is open, so progress routed to the oldest stream would miss the build.
	quick := eventsOf(t, b.post(t, "alice", sid, quickCall))
	long := eventsOf(t, b.post(t, "alice", sid, longBuild))
	readEvents(t, b.post(t, "alice", sid, progressFor(`"build"`)))
	if got, _ := long.next(); !strings.Contains(got, "notifications/progress") {
		t.Fatalf("first event %s, want the build's progress", got)
	}
	b.expire(t) // only the quick call's timer is still armed
	b.clk.Advance(requestTimeout)
	quick.all()
	readEvents(t, b.post(t, "alice", sid, `{"jsonrpc":"2.0","id":4,"method":"release"}`))
	if got := long.all(); len(got) != 1 || !strings.Contains(got[0], `"id":2`) || !strings.Contains(got[0], `"released"`) {
		t.Fatalf("after the timeout passed, the build's events are %q, want only its result", got)
	}
	if n := b.loggedTimeouts(); n != 1 {
		t.Fatalf("%d timeouts logged, want the quick call's only", n)
	}
}

func TestLegacyProgressIsRoutedByItsTokenOnlyWhenTheTokenNamesAnOpenRequest(t *testing.T) {
	for name, tc := range map[string]struct {
		token  string // the progressToken the upstream writes, as JSON; "" writes none
		toLong bool   // it reaches the build's stream; otherwise the oldest request's, as before #754
		method string // the notification's method; "" for notifications/progress
	}{
		"the build's token":                               {`"build"`, true, ""},
		"the build's token, re-encoded":                   {`"\u0062uild"`, true, ""},
		"a token no request sent":                         {`"other"`, false, ""},
		"the build's id, not its token":                   {`2`, false, ""},
		"no token":                                        {"", false, ""},
		"an object token":                                 {`{"t":"build"}`, false, ""},
		"another notification carrying the build's token": {token: `"build"`, method: "notifications/message"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBridge(t, nil)
			sid := b.initialize(t, "alice")
			quick := eventsOf(t, b.post(t, "alice", sid, quickCall))
			long := eventsOf(t, b.post(t, "alice", sid, longBuild))
			readEvents(t, b.post(t, "alice", sid, notificationFor(tc.token, tc.method)))
			readEvents(t, b.post(t, "alice", sid, `{"jsonrpc":"2.0","id":4,"method":"release"}`))
			quickGot, longGot := quick.all(), long.all()
			want, other := quickGot, longGot
			if tc.toLong {
				want, other = longGot, quickGot
			}
			if len(want) != 2 || !strings.Contains(want[0], `"method":"notifications/`) {
				t.Fatalf("the stream it should reach got %q, want the notification, then its result", want)
			}
			if len(other) != 1 || strings.Contains(other[0], `"method":"notifications/`) {
				t.Fatalf("the other stream got %q, want only its result", other)
			}
		})
	}
}

func TestLegacyProgressForAnAnsweredRequestIsNotRoutedByItsOldToken(t *testing.T) {
	b := newBridge(t, nil)
	sid := b.initialize(t, "alice")
	quick := eventsOf(t, b.post(t, "alice", sid, quickCall))
	// The build is answered at once, so its token names no open request any more.
	done := `{"jsonrpc":"2.0","id":2,"method":"echo","params":{"_meta":{"progressToken":"build"}}}`
	readEvents(t, b.post(t, "alice", sid, done))
	readEvents(t, b.post(t, "alice", sid, progressFor(`"build"`)))
	if got, _ := quick.next(); !strings.Contains(got, "notifications/progress") {
		t.Fatalf("the oldest open request's first event is %s, want the stray progress", got)
	}
}

func TestAProgressTokenIsKeyedAsAnIDIsAndOnlyWhenItIsAStringOrAnInteger(t *testing.T) {
	build := idKey([]byte(`"build"`))
	for msg, want := range map[string]string{
		`{"params":{"progressToken":"build"}}`:                         build,
		`{"params":{"progressToken":"\u0062uild"}}`:                    build,
		`{"params":{"progressToken":7}}`:                               idKey([]byte(`7`)),
		`{"params":{"progressToken":"7"}}`:                             idKey([]byte(`"7"`)),
		`{"params":{}}`:                                                "",
		`{"params":{"progressToken":null}}`:                            "",
		`{"params":{"progressToken":true}}`:                            "",
		`{"params":{"progressToken":1.5}}`:                             "",
		`{"params":{"progressToken":{"t":"build"}}}`:                   "",
		`{"params":{"progressToken":"build","progressToken":"other"}}`: "",
	} {
		if got := progressKey([]byte(msg), pathProgress); got != want {
			t.Errorf("progressKey(%s) = %q, want %q", msg, got, want)
		}
	}
	if idKey([]byte(`7`)) == idKey([]byte(`"7"`)) {
		t.Fatal("an integer token and the string of its digits share a key")
	}
}

// A legacy session is one user's, and so are its tokens (#754): progress for a token that another
// user's open request also sent never reaches that user's stream.
func TestLegacyProgressNeverReachesAnotherUsersRequestWithTheSameToken(t *testing.T) {
	b := newBridge(t, nil)
	alice, bob := b.initialize(t, "alice"), b.initialize(t, "bob")
	bobs := eventsOf(t, b.post(t, "bob", bob, longBuild))
	alices := eventsOf(t, b.post(t, "alice", alice, longBuild))
	readEvents(t, b.post(t, "alice", alice, progressFor(`"build"`)))
	release := `{"jsonrpc":"2.0","id":4,"method":"release"}`
	readEvents(t, b.post(t, "alice", alice, release))
	readEvents(t, b.post(t, "bob", bob, release))
	if got := alices.all(); len(got) != 2 || !strings.Contains(got[0], "notifications/progress") {
		t.Fatalf("alice's build got %q, want her progress, then her result", got)
	}
	if got := bobs.all(); len(got) != 1 || strings.Contains(got[0], "notifications/progress") {
		t.Fatalf("bob's build got %q, want only his result", got)
	}
}
