package gateway

import (
	"slices"
	"sync"
	"testing"
)

// received is what ch holds now, without waiting.
func received(ch <-chan ListChange) []ListChange {
	var out []ListChange
	for {
		select {
		case c, ok := <-ch:
			if !ok {
				return out
			}
			out = append(out, c)
		default:
			return out
		}
	}
}

// subscribeEach subscribes each of callers, users by subject, to g's changes until the test ends.
func subscribeEach(t *testing.T, g *Gateway, callers ...string) map[string]<-chan ListChange {
	t.Helper()
	subs := map[string]<-chan ListChange{}
	for _, who := range callers {
		ch, cancel := g.c.Changes.Subscribe("g", "user\x00"+who)
		t.Cleanup(cancel)
		subs[who] = ch
	}
	return subs
}

// heardRecovery checks that ch, a subscription of the user who, heard n times that upstream b's tools changed,
// for that user, and nothing else.
func heardRecovery(t *testing.T, when, who string, ch <-chan ListChange, n int) {
	t.Helper()
	got := received(ch)
	if len(got) != n || slices.ContainsFunc(got, func(c ListChange) bool {
		return c != ListChange{Resource: "g", Caller: "user\x00" + who, Upstream: "b", Kind: "tools"}
	}) {
		t.Errorf("%s: %s's stream heard %v, want %d changes of b's tools", when, who, got, n)
	}
}

// A caller's change reaches that caller's subscriptions at its resource only, never another
// caller's or another resource's (invariant 13); a public change reaches every subscription of the
// resource, and none of another.
func TestAChangeReachesOnlyTheSubscriptionsItConcerns(t *testing.T) {
	h := NewHub()
	alice, cancelA := h.Subscribe("g", "tid:alice")
	defer cancelA()
	alice2, cancelA2 := h.Subscribe("g", "tid:alice")
	defer cancelA2()
	bob, cancelB := h.Subscribe("g", "tid:bob")
	defer cancelB()
	other, cancelO := h.Subscribe("h", "tid:alice")
	defer cancelO()

	private := ListChange{Resource: "g", Caller: "tid:alice", Upstream: "a", Kind: "tools"}
	h.Publish(private)
	public := ListChange{Resource: "g", Upstream: "b", Kind: "prompts"}
	h.Publish(public)

	for _, c := range []struct {
		name string
		ch   <-chan ListChange
		want []ListChange
	}{
		{"alice's first stream", alice, []ListChange{private, public}},
		{"alice's second stream", alice2, []ListChange{private, public}},
		{"bob's stream", bob, []ListChange{public}},
		{"alice's stream at another resource", other, nil},
	} {
		got := received(c.ch)
		if len(got) != len(c.want) {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
				break
			}
		}
	}
}

// cancel ends a subscription: its channel closes, it receives nothing after, the hub holds it no
// more, and a second cancel does nothing.
func TestCancelEndsASubscriptionOnce(t *testing.T) {
	h := NewHub()
	ch, cancel := h.Subscribe("g", "tid:alice")
	if n := h.subscribers(); n != 1 {
		t.Fatalf("the hub holds %d subscriptions, want 1", n)
	}
	cancel()
	cancel()
	if n := h.subscribers(); n != 0 {
		t.Fatalf("after cancel the hub holds %d subscriptions, want 0", n)
	}
	h.Publish(ListChange{Resource: "g", Caller: "tid:alice", Upstream: "a", Kind: "tools"})
	if _, open := <-ch; open {
		t.Fatal("the channel is open after cancel, or received a change")
	}
}

// A subscription that falls behind never holds up a Publish: what it holds unread becomes one
// change of every list (Upstream and Kind ""), and what is published after reaches it as before.
func TestASubscriptionThatFallsBehindGetsOneChangeOfEveryList(t *testing.T) {
	h := NewHub()
	ch, cancel := h.Subscribe("g", "tid:alice")
	defer cancel()
	c := ListChange{Resource: "g", Caller: "tid:alice", Upstream: "a", Kind: "tools"}
	for range subscriptionBuffer + 1 {
		h.Publish(c)
	}
	every := ListChange{Resource: "g", Caller: "tid:alice"}
	if got := received(ch); len(got) != 1 || got[0] != every {
		t.Fatalf("after %d unread changes: %+v, want one change of every list", subscriptionBuffer+1, got)
	}
	h.Publish(c)
	if got := received(ch); len(got) != 1 || got[0] != c {
		t.Fatalf("the next change: %+v, want %+v", got, c)
	}
}

// Publishes and cancels at once never send on a closed channel nor block (run with -race).
func TestPublishAndCancelAtOnce(t *testing.T) {
	h := NewHub()
	var wg sync.WaitGroup
	for range 50 {
		_, cancel := h.Subscribe("g", "tid:alice")
		wg.Go(func() { h.Publish(ListChange{Resource: "g", Caller: "tid:alice", Upstream: "a", Kind: "tools"}) })
		wg.Go(func() { h.Publish(ListChange{Resource: "g", Upstream: "a", Kind: "tools"}) })
		wg.Go(cancel)
	}
	wg.Wait()
	if n := h.subscribers(); n != 0 {
		t.Fatalf("the hub holds %d subscriptions after every cancel, want 0", n)
	}
}
