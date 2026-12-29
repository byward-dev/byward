//go:build linux || darwin

package stdio

import (
	"encoding/json"
	"fmt"
	"net/http"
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
func TestACallAskedMoreThanBywardKeepsCountsAsWaitingUntilItEnds(t *testing.T) {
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

// The upstream may ask again the moment it reads an answer, before the answer's own request is done:
// the call already counts as answered, so with another call free, the question stays with its call.
// Clearing it after the send loses that race in some rounds only, so there are several.
func TestAQuestionAskedAsSoonAsAnAnswerIsReadStaysWithItsCall(t *testing.T) {
	b := newBridge(t, nil)
	a := asking{t, b, b.initialize(t, "alice")}
	for round := range 40 {
		id := fmt.Sprint(round)
		again := a.open("again"+id, "askagain")
		a.next("the first question", again, question(2*round+1))
		held := a.open("held"+id, "hold")
		a.answer(2*round + 1)
		a.next("the question after the answer", again, question(2*round+2))
		a.answer(2*round + 2)
		a.next("the call, answered twice", again, result("again"+id, 2*round+2))
		a.open("release"+id, "release").all()
		held.all()
	}
}
