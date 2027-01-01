//go:build linux || darwin

package stdio

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// question is the fake upstream's nth question of its client, as it writes it.
func question(n int) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":"srv-%d","method":"sampling/createMessage","params":{}}`, n)
}

// asking is one session with several requests in flight, whose streams and answers the test names.
type asking struct {
	t *testing.T
	b *bridgeHarness
	s string // the MCP session
}

// open sends method as the request id and returns its open stream.
func (a asking) open(id, method string) *events {
	a.t.Helper()
	return eventsOf(a.t, a.b.post(a.t, "alice", a.s, `{"jsonrpc":"2.0","id":"`+id+`","method":"`+method+`"}`))
}

// answer sends the client's answer to the nth question: {"to": n}.
func (a asking) answer(n int) {
	a.t.Helper()
	if res := a.b.post(a.t, "alice", a.s, fmt.Sprintf(`{"jsonrpc":"2.0","id":"srv-%d","result":{"to":%d}}`, n, n)); res.StatusCode != http.StatusAccepted {
		a.t.Fatalf("the answer to question %d: status %d, want 202", n, res.StatusCode)
	}
}

// next fails the test unless ev's next event is want.
func (a asking) next(what string, ev *events, want string) {
	a.t.Helper()
	if got, _ := ev.next(); got != want {
		a.t.Fatalf("%s: got %q, want %q", what, got, want)
	}
}

// result is the answer to the request id once its question n was answered.
func result(id string, n int) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":"%s","result":{"to":%d}}`, id, n)
}

// While one call waits for its user's answer, a second call's question goes out on the second call's
// stream, in time: on the first one's, the second got no first answer and was timed out while its
// user still had the question open (#1271).
func TestASecondCallsQuestionGoesToItsOwnStreamWhileAnotherCallWaitsForItsUser(t *testing.T) {
	b := timed(newBridge(t, nil))
	a := asking{t, b, b.initialize(t, "alice")}
	one := a.open("one", "ask")
	a.next("the first call", one, question(1))
	two := a.open("two", "ask")
	a.next("the second call", two, question(2))
	b.clk.Advance(requestTimeout)
	a.answer(2)
	a.next("the second call, answered", two, result("two", 2))
	a.answer(1)
	a.next("the first call, answered", one, result("one", 1))
	if n := b.loggedTimeouts(); n != 0 {
		t.Errorf("%d timeouts logged, want none", n)
	}
}

// An answer frees the call it was for, whichever call that is and in whatever order the answers come:
// each call's next question goes to its own stream.
func TestAnAnsweredCallGetsItsNextQuestionInWhateverOrderTheAnswersCome(t *testing.T) {
	for _, tc := range []struct {
		name  string
		order [2]int // the questions, in the order they are answered: 1 is the older call's, 2 the newer's
	}{
		{"the older call first", [2]int{1, 2}},
		{"the newer call first", [2]int{2, 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBridge(t, nil)
			a := asking{t, b, b.initialize(t, "alice")}
			calls := map[int]*events{}
			for n, id := range []string{"one", "two"} {
				calls[n+1] = a.open(id, "askagain")
				a.next("call "+id, calls[n+1], question(n+1))
			}
			for i, n := range tc.order {
				a.answer(n)
				a.next(fmt.Sprintf("call %d's next question", n), calls[n], question(3+i))
			}
		})
	}
}

// With every call waiting for its user, a further question goes to the oldest, and is still answered.
func TestAQuestionWithEveryCallWaitingGoesToTheOldest(t *testing.T) {
	b := newBridge(t, nil)
	a := asking{t, b, b.initialize(t, "alice")}
	one := a.open("one", "ask")
	a.next("the first call", one, question(1))
	two := a.open("two", "asktwo")
	a.next("the second call", two, question(2))
	a.next("the first call, once both wait", one, question(3))
	a.answer(2)
	a.answer(3)
	a.next("the second call, answered twice", two, result("two", 3))
}

// A ping the client has not answered yet is no question: the older call's question still goes to it.
func TestAnUnansweredPingLeavesTheNextQuestionWithItsCall(t *testing.T) {
	b := newBridge(t, nil)
	a := asking{t, b, b.initialize(t, "alice")}
	one := a.open("one", "pingask")
	a.next("the first call", one, `{"jsonrpc":"2.0","id":"ping","method":"ping"}`)
	a.open("two", "hold")
	a.open("three", "release")
	a.next("the first call, its ping unanswered", one, question(1))
}

// A ping goes, as a question does, to a call that does not wait for its user.
func TestAPingGoesToACallThatDoesNotWaitForItsUser(t *testing.T) {
	b := newBridge(t, nil)
	a := asking{t, b, b.initialize(t, "alice")}
	a.next("the first call", a.open("one", "ask"), question(1))
	a.next("the second call", a.open("two", "pingask"), `{"jsonrpc":"2.0","id":"ping","method":"ping"}`)
}

// A call asked more questions than byward keeps by id counts as waiting until it ends, though every
// kept one is answered: the rest may still be open.
func TestACallAskedMoreThanBywardKeepsStillCountsAsWaitingOnceTheKeptOnesAreAnswered(t *testing.T) {
	flooded, free := newStream(json.RawMessage(`1`)), newStream(json.RawMessage(`2`))
	s := &session{posts: []*stream{flooded, free}}
	id := func(n int) json.RawMessage { return json.RawMessage(fmt.Sprintf(`"q%d"`, n)) }
	for n := range 65 { // one more than are kept
		flooded.ask(id(n))
	}
	if n := len(flooded.asked); n != 64 {
		t.Fatalf("%d questions kept, want 64", n)
	}
	for n := range 65 {
		s.answered(id(n))
	}
	if s.requestStream() != free {
		t.Error("the next question goes to the call asked too many, want the other one")
	}
}

// The upstream may ask again the moment it reads an answer, before the answer's own request is done,
// so the call counts as answered before the answer is written.
func TestACallCountsAsAnsweredBeforeTheUpstreamCanReadTheAnswer(t *testing.T) {
	b := newBridge(t, nil)
	a := asking{t, b, b.initialize(t, "alice")}
	one := a.open("one", "ask")
	a.next("the call", one, question(1))
	s := b.sessionOf(a.s)
	s.p.turn <- struct{}{} // white-box: nothing can be written to the upstream meanwhile
	unlock := sync.OnceFunc(func() { <-s.p.turn })
	defer unlock()
	answered := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		answered <- b.serve(context.Background(), http.MethodPost, "alice", a.s, `{"jsonrpc":"2.0","id":"srv-1","result":{"to":1}}`)
	}()
	eventually(t, "the call to count as answered while its answer is unwritten", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return !s.posts[0].hasOpenQuestion()
	})
	unlock()
	if res := <-answered; res.Code != http.StatusAccepted {
		t.Errorf("the answer: status %d, want 202", res.Code)
	}
	a.next("the call, answered", one, result("one", 1))
}

// A client that refuses a question has answered it too: the call's next question stays with it.
func TestAnErrorAnswerFreesTheCall(t *testing.T) {
	b := newBridge(t, nil)
	a := asking{t, b, b.initialize(t, "alice")}
	one := a.open("one", "askagain")
	a.next("the first call", one, question(1))
	a.open("two", "hold")
	b.post(t, "alice", a.s, `{"jsonrpc":"2.0","id":"srv-1","error":{"code":-1,"message":"User rejected sampling request"}}`)
	a.next("the first call, its question refused", one, question(2))
}

// What makes the older of two calls count as waiting for its user, by where the next question goes.
func TestWhatCountsAsAnOpenQuestion(t *testing.T) {
	ask := func(id, method string) func(*session) {
		return func(s *session) {
			s.route(&parcel{msg: []byte(`{"jsonrpc":"2.0","id":` + id + `,"method":"` + method + `"}`)})
		}
	}
	long := func(n int) string { return `"` + strings.Repeat("q", n-2) + `"` } // an ID of n bytes, quotes included
	answer := func(id string) func(*session) { return func(s *session) { s.answered(json.RawMessage(id)) } }
	for _, tc := range []struct {
		name    string
		before  []func(*session)
		waiting bool
	}{
		{"a roots/list", []func(*session){ask(`"q1"`, "roots/list")}, true},
		{"an elicitation", []func(*session){ask(`"q1"`, "elicitation/create")}, true},
		{"an answered one whose ID the client wrote in another form", []func(*session){ask(`"a/b"`, "roots/list"), answer(`"a\/b"`)}, false},
		{"an answered one whose ID the upstream wrote in another form", []func(*session){ask(`"a\/b"`, "roots/list"), answer(`"a/b"`)}, false},
		{"one its upstream cancelled", []func(*session){ask(`"q1"`, "elicitation/create"), func(s *session) {
			s.route(&parcel{msg: []byte(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"q1"}}`)})
		}}, true},
		{"an answered one with the longest ID kept", []func(*session){ask(long(256), "roots/list"), answer(long(256))}, false},
		{"an answered one with an ID too long to keep", []func(*session){ask(long(257), "roots/list"), answer(long(257))}, true},
		{"a notification", []func(*session){func(s *session) { s.route(&parcel{msg: []byte(`{"jsonrpc":"2.0","method":"notifications/message"}`)}) }}, false},
		{"one of two answered", []func(*session){
			func(s *session) { s.posts[0].ask(json.RawMessage(`"q1"`)); s.posts[0].ask(json.RawMessage(`"q2"`)) }, answer(`"q1"`)}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			older, newer := newStream(json.RawMessage(`1`)), newStream(json.RawMessage(`2`))
			s := &session{posts: []*stream{older, newer}, getStream: newStream(nil)} // a client may keep a GET stream open
			for _, step := range tc.before {
				step(s)
			}
			to, want := len(newer.out), 0
			if tc.waiting {
				want = 1
			}
			ask(`"next"`, "sampling/createMessage")(s)
			if got := len(newer.out) - to; got != want {
				t.Errorf("%d next questions went to the newer call, want %d", got, want)
			}
		})
	}
}

// A notification still goes to the oldest call, whether or not that one waits for its user.
func TestANotificationGoesToTheOldestCallThoughItWaitsForItsUser(t *testing.T) {
	older, newer := newStream(json.RawMessage(`1`)), newStream(json.RawMessage(`2`))
	s := &session{posts: []*stream{older, newer}}
	older.ask(json.RawMessage(`"q1"`))
	s.route(&parcel{msg: []byte(`{"jsonrpc":"2.0","method":"notifications/message"}`)})
	if len(older.out) != 1 || len(newer.out) != 0 {
		t.Errorf("the older call got %d messages and the newer %d, want 1 and 0", len(older.out), len(newer.out))
	}
}

// An ID too long to keep is not kept: 64 of them would hold as much as the upstream cares to write.
func TestAnIDTooLongToKeepIsNotStored(t *testing.T) {
	st := newStream(json.RawMessage(`1`))
	st.ask(json.RawMessage(`"` + strings.Repeat("q", 1<<20) + `"`))
	if len(st.asked) != 0 || !st.hasOpenQuestion() {
		t.Errorf("%d IDs kept, waiting %t; want none kept and the call waiting", len(st.asked), st.hasOpenQuestion())
	}
}

// A question on the GET stream belongs to no call, and no answer would clear it there.
func TestAQuestionOnTheGETStreamIsNotRecorded(t *testing.T) {
	s := &session{getStream: newStream(nil)}
	s.route(&parcel{msg: []byte(question(1))})
	if len(s.getStream.out) != 1 || s.getStream.hasOpenQuestion() {
		t.Errorf("%d messages on the GET stream, recorded %t; want 1 and not recorded", len(s.getStream.out), s.getStream.hasOpenQuestion())
	}
}

// A question that a full stream could not take was refused to the upstream, so no answer will come:
// the call does not count as waiting for one. Set up as
// TestFullStreamDropsNotificationsAndAnswersUpstreamRequestsWithAnErrorAtOnce is.
func TestAQuestionRefusedForAFullStreamIsNotOpen(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.Command = []string{fakeBin, "-mcp"} })
	st := newStream(json.RawMessage(`1`))
	s := &session{p: h.get(t, "s1", alice), log: slog.New(h.log), posts: []*stream{st}}
	for range streamBuffer {
		st.out <- &parcel{msg: []byte(`{}`)}
	}
	s.route(&parcel{msg: []byte(question(1))})
	if st.hasOpenQuestion() {
		t.Error("the call counts as waiting for an answer to a question it never carried")
	}
}
