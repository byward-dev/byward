package server

import (
	"testing"

	"github.com/byward-dev/byward/internal/broker"
)

// A callback that has spent its login finishes on its own, detached from its request; the shutdown
// waits for it, so it must end inside the grace, while the store is still open (ADR-0018 §9, #672).
func TestACallbackPastItsLoginFinishesInsideTheShutdownGrace(t *testing.T) {
	if broker.CallbackTimeout >= stopBudget {
		t.Fatalf("broker.CallbackTimeout %s, Run's shutdown budget %s: a callback in flight at shutdown would outlive the grace", broker.CallbackTimeout, stopBudget)
	}
}

// A revocation finishes detached from its request, and each detached call starts its own bound: a
// /revoke by a client refused at lookup makes three in a row (the client's lookup, the token's, then
// its revocation). The shutdown waits for them, so they must end inside the grace, while the store
// is still open (#693).
func TestARevocationOnARequestThatEndsFinishesInsideTheShutdownGrace(t *testing.T) {
	if 3*broker.DetachedTimeout >= stopBudget {
		t.Fatalf("broker.DetachedTimeout %s, Run's shutdown budget %s: three detached store calls in flight at shutdown would outlive the grace", broker.DetachedTimeout, stopBudget)
	}
}
