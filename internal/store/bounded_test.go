package store_test

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/store/storetest"
	"github.com/byward-dev/byward/internal/testutil/memstore"
)

// unbounded are the store.Store methods Bounded passes on with the caller's context as it is: no
// OAuth request waits on them (the deny list's sync, the gateway's events, expired-row collection).
var unbounded = map[string]bool{"Revocations": true, "PublishEvent": true, "EventsSince": true, "Collect": true}

// Every store.Store method Bounded serves reaches the store under a context that ends d after the
// call starts, and every one in unbounded under the caller's own (#1109). Walking store.Store keeps
// a method added later from being passed on unbounded unnoticed.
func TestBoundedGivesEveryRequestPathCallItsOwnDeadline(t *testing.T) {
	const d = 5 * time.Second
	st := reflect.TypeFor[store.Store]()
	for i := range st.NumMethod() {
		m := st.Method(i)
		t.Run(m.Name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				inner := memstore.New()
				var got context.Context
				inner.OnCall(func(method string, ctx context.Context) {
					if method == m.Name {
						got = ctx
					}
				})
				args := []reflect.Value{reflect.ValueOf(context.Background())}
				for j := 1; j < m.Type.NumIn(); j++ {
					args = append(args, reflect.Zero(m.Type.In(j)))
				}
				start := time.Now()
				reflect.ValueOf(store.Bounded(inner, d)).MethodByName(m.Name).Call(args)
				if got == nil {
					t.Fatal("the call never reached the store")
				}
				deadline, has := got.Deadline()
				switch {
				case unbounded[m.Name] && has:
					t.Errorf("deadline %v, want the caller's context, which has none", deadline)
				case !unbounded[m.Name] && (!has || !deadline.Equal(start.Add(d))):
					t.Errorf("deadline %v (set %v), want %v from the call's start", deadline.Sub(start), has, d)
				}
			})
		})
	}
}

// Bounded keeps the store's contract: it passes every argument on in its place.
func TestBoundedConformance(t *testing.T) {
	storetest.Run(t, func(*testing.T) store.Store { return store.Bounded(memstore.New(), time.Minute) })
}

// A store that stops answering without closing its connections fails a bounded call with the
// deadline's error when the bound runs out, not when the caller gives up (#1109); a caller whose
// own context ends first still gets context.Canceled, which the broker answers as the ended request.
func TestABoundedCallToAHungStoreEndsAtTheBound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		inner := memstore.New()
		inner.Hang("RefreshToken")
		st := store.Bounded(inner, 5*time.Second)

		start := time.Now()
		_, err := st.RefreshToken(context.Background(), [32]byte{}, start)
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != 5*time.Second {
			t.Errorf("after %v: %v, want context.DeadlineExceeded after 5s", time.Since(start), err)
		}

		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		time.AfterFunc(time.Second/2, stop)
		start = time.Now()
		if _, err := st.RefreshToken(ctx, [32]byte{}, start); !errors.Is(err, context.Canceled) || time.Since(start) != time.Second/2 {
			t.Errorf("caller gone after 0.5s: %v after %v, want context.Canceled then", err, time.Since(start))
		}
	})
}
