package broker

import (
	"context"
	"math"
	"time"

	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/registration"
)

// audWarnedClients is how many clients a replica warns about by ID, each once, for an accepted
// client assertion's aud other than the issuer alone; new clients past it share one warning, so a
// stream of CIMD client IDs cannot grow the table. The metric counts every assertion regardless.
const audWarnedClients = 10_000

// assertionAudWarning is the WARN for a client assertion whose aud is not the issuer alone.
const assertionAudWarning = "a client assertion's aud is not the issuer alone: accepted for now, refused in a later release (RFC 10070 §4; byward-dev/byward#1062); " +
	"the client should sign the issuer from /.well-known/oauth-authorization-server as its only aud"

// newAudWarnings allows one warning per client, for ever (logging.Limiter, burst 1).
func newAudWarnings(now func() time.Time) *logging.Limiter {
	return logging.NewLimiter(1, time.Duration(math.MaxInt64), audWarnedClients, now)
}

// observeAssertionAud counts the aud form of an accepted client assertion, and warns, once per
// client on this replica, of a form RFC 10070 §4 refuses: byward accepts it until #1062. It never
// logs the assertion. form is "" for a client that did not authenticate with one.
func (b *Broker) observeAssertionAud(ctx context.Context, clientID string, form registration.AudForm) {
	if form == "" {
		return
	}
	b.cfg.ObserveAssertionAud(string(form))
	if form == registration.AudIssuer {
		return
	}
	if ok, _ := b.audWarned.Allow(clientID); ok {
		b.cfg.Log.WarnContext(ctx, assertionAudWarning, "client_id", clientID, "client_assertion_aud", string(form))
	}
}
