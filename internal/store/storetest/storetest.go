// Package storetest is the conformance suite every store adapter must pass (ADR-0007 §1). An
// adapter's test calls Run with a constructor for a fresh, empty store. What needs the adapter's
// own help, its row counts and its migration fixtures, CollectDropsExpiredSpent and CheckFixture
// check.
package storetest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/store"
)

// t0 is a fixed instant; every time in the suite is relative to it.
var t0 = time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)

// tick is the smallest time difference the suite relies on. Adapters may store microseconds
// (PostgreSQL) or milliseconds; nothing finer is tested.
const tick = time.Millisecond

// otherZone checks that adapters compare instants, not wall-clock text.
var otherZone = time.FixedZone("UTC+2", 2*60*60)

// runCases are Run's: every contract of store.Store, each checked on a fresh store.
var runCases = []struct {
	name string
	fn   func(*testing.T, store.Store)
}{
	{"CreateGrantSetsEpochAndRoundTrips", createGrantSetsEpochAndRoundTrips},
	{"GrantIgnoresExpiry", grantIgnoresExpiry},
	{"GrantIDsAreUnique", grantIDsAreUnique},
	{"UnknownGrantIsNotFound", unknownGrantIsNotFound},
	{"IncompleteGrantsAndCutOffsAreInvalid", incompleteGrantsAndCutOffsAreInvalid},
	{"StoredValuesAreCopies", storedValuesAreCopies},
	{"NilSlicesComeBackNil", nilSlicesComeBackNil},
	{"CodeIsConsumedOnce", codeIsConsumedOnce},
	{"ConcurrentConsumeHasOneWinner", concurrentConsumeHasOneWinner},
	{"ALoginIsSpentOnceUntilItsExpiry", spentOnceUntilItsExpiry(store.Store.SpendLogin)},
	{"ConcurrentSpendsOfALoginHaveOneWinner", concurrentSpendsHaveOneWinner(store.Store.SpendLogin)},
	{"AClientAssertionIsSpentOnceUntilItsExpiry", spentOnceUntilItsExpiry(store.Store.SpendAssertion)},
	{"ConcurrentSpendsOfAClientAssertionHaveOneWinner", concurrentSpendsHaveOneWinner(store.Store.SpendAssertion)},
	{"TheFirstAnswerToAFlowHoldsUntilItsExpiry", theFirstAnswerToAFlowHoldsUntilItsExpiry},
	{"ConcurrentAnswersToAFlowHaveOneWinner", concurrentAnswersToAFlowHaveOneWinner},
	{"APriorAnswerReadNeverDisagreesWithTheRecordedAnswer", aPriorAnswerReadNeverDisagreesWithTheRecordedAnswer},
	{"EventsAreNumberedInPublishOrderAndReadBackAfterANumber", eventsAreNumberedInPublishOrderAndReadBackAfterANumber},
	{"AnEventWithoutItsResourceKindOrTimeIsInvalidAndNotPublished", anEventWithoutItsResourceKindOrTimeIsInvalidAndNotPublished},
	{"CollectDropsOldEventsAndNumbersNeverGoBack", collectDropsOldEventsAndNumbersNeverGoBack},
	{"ConcurrentPublishesGetOneNumberEach", concurrentPublishesGetOneNumberEach},
	{"ACursorReadsEachEventOnceAndThosePublishedAfterItsEventsWentBack", aCursorReadsEachEventOnceAndThosePublishedAfterItsEventsWentBack},
	{"ExpiredCodeIsNotFound", expiredCodeIsNotFound},
	{"CodeNeedsAGrantAndIsUniquePerGrant", codeNeedsAGrantAndIsUniquePerGrant},
	{"RefreshTokenRoundTripsAndIdleExpires", refreshTokenRoundTripsAndIdleExpires},
	{"RefreshTokenNeedsAGrantAndAUniqueHash", refreshTokenNeedsAGrantAndAUniqueHash},
	{"RevokeGrantDeletesItsRowsAndRecordsARevocation", revokeGrantDeletesItsRowsAndRecordsARevocation},
	{"RedeemGrantMarksTheGrantRedeemedSetsItsExpiryAndRefusesBadInput", redeemGrantMarksTheGrantRedeemedSetsItsExpiryAndRefusesBadInput},
	{"SetIdPTokensReplacesALiveGrantsTokensOnly", setIdPTokensReplacesALiveGrantsTokensOnly},
	{"SetIdPTokensFromTwoReplicasKeepsTheFirst", setIdPTokensFromTwoReplicasKeepsTheFirst},
	{"SetIdPTokensAndRevokeSubjectNeverRestoreAGrant", setIdPTokensAndRevokeSubjectNeverRestoreAGrant},
	{"RotateMakesTheNextTokenCurrent", rotateMakesTheNextTokenCurrent},
	{"RetryWithinGraceRotatesTheSuccessor", retryWithinGraceRotatesTheSuccessor},
	{"RetryByAClockBehindTheRotationIsWithinTheGrace", retryByAClockBehindTheRotationIsWithinTheGrace},
	{"ReuseRevokesTheGrant", reuseRevokesTheGrant},
	{"ARotationPastMaxRotatedRevokesTheGrant", aRotationPastMaxRotatedRevokesTheGrant},
	{"RotateRefusesBadRequests", rotateRefusesBadRequests},
	{"RotateAndRevokeGrantNeverRestoreAGrant", rotateAndRevokeGrantNeverRestoreAGrant},
	{"PutRefreshTokenIgnoresRotatedAt", putRefreshTokenIgnoresRotatedAt},
	{"ConcurrentRotationWithoutGraceHasOneWinner", concurrentRotationWithoutGraceHasOneWinner},
	{"RevokeUnknownGrantRecordsNothing", revokeUnknownGrantRecordsNothing},
	{"RevokeSubjectCutsOffEarlierGrants", revokeSubjectCutsOffEarlierGrants},
	{"RevocationsAreOldestFirst", revocationsAreOldestFirst},
	{"CutOffRefusesLaterCreatedEarlierGrants", cutOffRefusesLaterCreatedEarlierGrants},
	{"RevokeSubjectAndCreateGrantNeverLeaveACoveredGrant", revokeSubjectAndCreateGrantNeverLeaveACoveredGrant},
	{"RevokeAllCutsOffEveryEarlierGrant", revokeAllCutsOffEveryEarlierGrant},
	{"RevokeAllRefusesLaterCreatedEarlierGrantsOfAnySubject", revokeAllRefusesLaterCreatedEarlierGrantsOfAnySubject},
	{"RevokeAllAndCreateGrantNeverLeaveACoveredGrant", revokeAllAndCreateGrantNeverLeaveACoveredGrant},
	{"AnEmptySubjectRevokesNobody", anEmptySubjectRevokesNobody},
	{"CollectRemovesExpiredRowsOnly", collectRemovesExpiredRowsOnly},
	{"CollectRemovesOldRevocations", collectRemovesOldRevocations},
	{"ConcurrentUseIsSafe", concurrentUseIsSafe},
	{"ClientRoundTripsAsACopy", clientRoundTripsAsACopy},
	{"ClientIDsAreUniqueAndIncompleteClientsInvalid", clientIDsAreUniqueAndIncompleteClientsInvalid},
	{"CreateClientAtTheCapDeletesTheOldestUnused", createClientAtTheCapDeletesTheOldestUnused},
	{"CreateClientCountsOnlyLiveClientsTowardsTheCap", createClientCountsOnlyLiveClientsTowardsTheCap},
	{"AClientMarkedUsedIsNotDeletedByAConcurrentRegistration", aClientMarkedUsedIsNotDeletedByAConcurrentRegistration},
	{"ConcurrentCreateClientNeverExceedsTheCap", concurrentCreateClientNeverExceedsTheCap},
	{"CreateGrantEvictsTheSubjectsOldestUnredeemedGrantPastTheCap", createGrantEvictsTheSubjectsOldestUnredeemedGrantPastTheCap},
	{"CreateGrantCountsLiveUnredeemedGrantsAndEvictsOldestFirst", createGrantCountsLiveUnredeemedGrantsAndEvictsOldestFirst},
	{"AGrantWithoutIdPTokensIsNeitherCappedNorCounted", aGrantWithoutIdPTokensIsNeitherCappedNorCounted},
	{"ConcurrentCreateGrantNeverLeavesMoreThanTheCap", concurrentCreateGrantNeverLeavesMoreThanTheCap},
	{"ASignInNeverCountsOrEvictsARedeemedGrant", aSignInNeverCountsOrEvictsARedeemedGrant},
	{"RedeemGrantEvictsTheSubjectsOldestRedeemedGrantPastTheCap", redeemGrantEvictsTheSubjectsOldestRedeemedGrantPastTheCap},
	{"ConcurrentRedeemGrantNeverLeavesMoreThanTheCap", concurrentRedeemGrantNeverLeavesMoreThanTheCap},
	{"UseClientMarksUseAndExtendsWithoutShortening", useClientMarksUseAndExtendsWithoutShortening},
	{"CollectRemovesExpiredClientsAndClientsUnusedForTheirFirstDay", collectRemovesExpiredClientsAndClientsUnusedForTheirFirstDay},
	{"ConsentRoundTripsAsACopyAndIsReplaced", consentRoundTripsAsACopyAndIsReplaced},
	{"ConsentKeepsItsLifetimeMarkUntilReplaced", consentKeepsItsLifetimeMarkUntilReplaced},
	{"ConsentKeepsTheLifetimeItsPageShowedUntilReplaced", consentKeepsTheLifetimeItsPageShowedUntilReplaced},
	{"IncompleteConsentsAreInvalid", incompleteConsentsAreInvalid},
	{"RevokeGrantForgetsItsUsersConsentsForItsClient", revokeGrantForgetsItsUsersConsentsForItsClient},
	{"RefreshTokenReuseForgetsItsUsersConsentsForItsClient", refreshTokenReuseForgetsItsUsersConsentsForItsClient},
	{"SetIdPTokensAfterARevocationNeverRestoresTheConsent", setIdPTokensAfterARevocationNeverRestoresTheConsent},
	{"RevokeSubjectAndRevokeAllForgetConsentsBeforeTheCutOff", revokeSubjectAndRevokeAllForgetConsentsBeforeTheCutOff},
	{"ARetainedCutOffRefusesEarlierConsents", aRetainedCutOffRefusesEarlierConsents},
	{"CollectRemovesExpiredConsentsAndAnExpiredGrantForgetsNothing", collectRemovesExpiredConsentsAndAnExpiredGrantForgetsNothing},
	{"CallsUnderAnEndedContextFailAndChangeNothing", callsUnderAnEndedContextFailAndChangeNothing},
}

// Run runs every contract of store.Store against stores from newStore, one fresh store per test.
func Run(t *testing.T, newStore func(t *testing.T) store.Store) {
	for _, tc := range runCases {
		t.Run(tc.name, func(t *testing.T) { tc.fn(t, newStore(t)) })
	}
}

var ctx = context.Background()

func grant(id, subject string) store.Grant {
	return store.Grant{
		ID: id, ClientID: "client-" + id, Subject: subject, Issuer: "https://idp.example/v2.0",
		Resource: "https://mcp.example.com/mcp", Scopes: []string{"mcp"}, IdPTokens: []byte("sealed-idp-" + id),
		CreatedAt: t0, ExpiresAt: t0.Add(30 * 24 * time.Hour),
	}
}

func pendingCode(grantID string) store.PendingCode {
	return store.PendingCode{
		GrantID: grantID, ClientID: "client-" + grantID, RedirectURI: "http://127.0.0.1:33418/callback",
		CodeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", Scopes: []string{"mcp"}, ExpiresAt: t0.Add(time.Minute),
	}
}

func refresh(grantID string, n int) store.RefreshToken {
	return store.RefreshToken{
		Hash: sha256.Sum256(fmt.Appendf(nil, "%s-%d", grantID, n)), GrantID: grantID, ClientID: "client-" + grantID,
		CreatedAt: t0, IdleExpiresAt: t0.Add(14 * 24 * time.Hour),
	}
}

func mustCreate(t *testing.T, s store.Store, g store.Grant) store.Grant {
	t.Helper()
	got, _, err := s.CreateGrant(ctx, g, 0)
	if err != nil {
		t.Fatalf("CreateGrant(%s): %v", g.ID, err)
	}
	return got
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// revokeSubject revokes subject and returns how many grants that deleted.
func revokeSubject(t *testing.T, s store.Store, subject string, before, at time.Time) int {
	t.Helper()
	n, err := s.RevokeSubject(ctx, subject, before, at)
	must(t, err)
	return n
}

func wantErr(t *testing.T, what string, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("%s: err = %v, want %v", what, err, want)
	}
}

func grantsEqual(a, b store.Grant) bool {
	return a.ID == b.ID && a.ClientID == b.ClientID && a.Subject == b.Subject && a.Issuer == b.Issuer &&
		a.Resource == b.Resource && slices.Equal(a.Scopes, b.Scopes) && bytes.Equal(a.IdPTokens, b.IdPTokens) &&
		a.CreatedAt.Equal(b.CreatedAt) && a.ExpiresAt.Equal(b.ExpiresAt) && a.Epoch == b.Epoch
}

func codesEqual(a, b store.PendingCode) bool {
	return a.GrantID == b.GrantID && a.ClientID == b.ClientID && a.RedirectURI == b.RedirectURI &&
		a.CodeChallenge == b.CodeChallenge && slices.Equal(a.Scopes, b.Scopes) && a.ExpiresAt.Equal(b.ExpiresAt)
}

func createGrantSetsEpochAndRoundTrips(t *testing.T, s store.Store) {
	in := grant("g1", "tid:alice")
	in.Epoch = -7 // the caller's value is ignored
	created := mustCreate(t, s, in)
	if created.Epoch <= 0 {
		t.Fatalf("Epoch = %d, want a positive epoch set by the store", created.Epoch)
	}
	in.Epoch = created.Epoch
	if !grantsEqual(created, in) {
		t.Fatalf("CreateGrant returned %+v, want %+v", created, in)
	}
	got, err := s.Grant(ctx, "g1")
	must(t, err)
	if !grantsEqual(got, created) {
		t.Fatalf("Grant = %+v, want %+v", got, created)
	}
	noIdP := grant("g2", "tid:alice")
	noIdP.IdPTokens = nil
	mustCreate(t, s, noIdP)
	if got, _ := s.Grant(ctx, "g2"); len(got.IdPTokens) != 0 {
		t.Fatalf("IdPTokens = %q, want none", got.IdPTokens)
	}
}

func grantIgnoresExpiry(t *testing.T, s store.Store) {
	long := grant("expired-long-ago", "tid:alice")
	long.CreatedAt, long.ExpiresAt = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2000, 2, 1, 0, 0, 0, 0, time.UTC)
	mustCreate(t, s, long)
	if _, err := s.Grant(ctx, long.ID); err != nil {
		t.Fatalf("Grant of an expired, uncollected grant: %v (expiry is the caller's check)", err)
	}
}

func grantIDsAreUnique(t *testing.T, s store.Store) {
	mustCreate(t, s, grant("g1", "tid:alice"))
	_, _, err := s.CreateGrant(ctx, grant("g1", "tid:bob"), 0)
	wantErr(t, "second CreateGrant with the same ID", err, store.ErrExists)
	if got, _ := s.Grant(ctx, "g1"); got.Subject != "tid:alice" {
		t.Fatalf("existing grant overwritten: subject %q", got.Subject)
	}
}

func unknownGrantIsNotFound(t *testing.T, s store.Store) {
	_, err := s.Grant(ctx, "nope")
	wantErr(t, "Grant", err, store.ErrNotFound)
}

func incompleteGrantsAndCutOffsAreInvalid(t *testing.T, s store.Store) {
	for name, edit := range map[string]func(*store.Grant){
		"no ID":                func(g *store.Grant) { g.ID = "" },
		"no client":            func(g *store.Grant) { g.ClientID = "" },
		"no subject":           func(g *store.Grant) { g.Subject = "" },
		"no lifetime":          func(g *store.Grant) { g.ExpiresAt = time.Time{} },
		"expires when created": func(g *store.Grant) { g.ExpiresAt = g.CreatedAt },
	} {
		t.Run(name, func(t *testing.T) {
			g := grant("g-"+name, "tid:alice")
			edit(&g)
			_, _, err := s.CreateGrant(ctx, g, 0)
			wantErr(t, "CreateGrant", err, store.ErrInvalid)
			if g.ID != "" {
				_, err := s.Grant(ctx, g.ID)
				wantErr(t, "the refused grant", err, store.ErrNotFound)
			}
		})
	}
	_, err := s.RevokeSubject(ctx, "", t0, t0)
	wantErr(t, "RevokeSubject without a subject", err, store.ErrInvalid)
	if revs, err := s.Revocations(ctx); err != nil || len(revs) != 0 {
		t.Fatalf("revocations = %+v, %v; want none", revs, err)
	}
}

// A nil slice is returned as nil, not as an empty one: callers that compare with reflect.DeepEqual
// or encode JSON (null versus []) see the same value from every adapter.
func nilSlicesComeBackNil(t *testing.T, s store.Store) {
	g := grant("g1", "tid:alice")
	g.Scopes, g.IdPTokens = nil, nil
	if created := mustCreate(t, s, g); created.Scopes != nil || created.IdPTokens != nil {
		t.Fatalf("CreateGrant returned Scopes %#v, IdPTokens %#v; want nil", created.Scopes, created.IdPTokens)
	}
	if got, err := s.Grant(ctx, "g1"); err != nil || got.Scopes != nil || got.IdPTokens != nil {
		t.Fatalf("Grant Scopes %#v, IdPTokens %#v (%v); want nil", got.Scopes, got.IdPTokens, err)
	}
	c := pendingCode("g1")
	c.Scopes = nil
	must(t, s.PutCode(ctx, c))
	if got, err := s.ConsumeCode(ctx, "g1", t0); err != nil || got.Scopes != nil {
		t.Fatalf("ConsumeCode Scopes = %#v (%v), want nil", got.Scopes, err)
	}
}

func storedValuesAreCopies(t *testing.T, s store.Store) {
	g := grant("g1", "tid:alice")
	created := mustCreate(t, s, g)
	g.Scopes[0], g.IdPTokens[0] = "changed", 'X'
	if created.Scopes[0] != "mcp" || created.IdPTokens[0] != 's' {
		t.Fatal("changing the caller's grant after CreateGrant changed the grant it returned")
	}
	got, _ := s.Grant(ctx, "g1")
	if got.Scopes[0] != "mcp" || got.IdPTokens[0] != 's' {
		t.Fatal("changing the caller's grant after CreateGrant changed the stored one")
	}
	created.Scopes[0], created.IdPTokens[0] = "changed", 'X'
	if stored, _ := s.Grant(ctx, "g1"); stored.Scopes[0] != "mcp" || stored.IdPTokens[0] != 's' {
		t.Fatal("changing the grant CreateGrant returned changed the stored one")
	}
	got.Scopes[0], got.IdPTokens[0] = "changed", 'X'
	if again, _ := s.Grant(ctx, "g1"); again.Scopes[0] != "mcp" || again.IdPTokens[0] != 's' {
		t.Fatal("changing a returned grant changed the stored one")
	}
	c := pendingCode("g1")
	must(t, s.PutCode(ctx, c))
	c.Scopes[0] = "changed"
	consumed, err := s.ConsumeCode(ctx, "g1", t0)
	must(t, err)
	if consumed.Scopes[0] != "mcp" {
		t.Fatal("changing the caller's code after PutCode changed the stored one")
	}
}

func codeIsConsumedOnce(t *testing.T, s store.Store) {
	mustCreate(t, s, grant("g1", "tid:alice"))
	want := pendingCode("g1")
	must(t, s.PutCode(ctx, want))
	got, err := s.ConsumeCode(ctx, "g1", t0)
	must(t, err)
	if !codesEqual(got, want) {
		t.Fatalf("ConsumeCode = %+v, want %+v", got, want)
	}
	_, err = s.ConsumeCode(ctx, "g1", t0)
	wantErr(t, "second ConsumeCode", err, store.ErrConsumed)
	_, err = s.ConsumeCode(ctx, "unknown", t0)
	wantErr(t, "ConsumeCode of an unknown grant", err, store.ErrNotFound)
}

// spendFunc is SpendLogin or SpendAssertion: both record a hash as spent until an expiry.
type spendFunc func(store.Store, context.Context, [sha256.Size]byte, time.Time, time.Time) error

// A login or a client assertion is spent once: the first spend is nil, a later one before its
// expiry ErrConsumed. Another hash is independent, and once the record has expired it is gone (what
// it stood for has expired with it). An expiry not after now is ErrInvalid.
func spentOnceUntilItsExpiry(spend spendFunc) func(*testing.T, store.Store) {
	return func(t *testing.T, s store.Store) {
		a, b := sha256.Sum256([]byte("spent-a")), sha256.Sum256([]byte("spent-b"))
		expires := t0.Add(10 * time.Minute)
		must(t, spend(s, ctx, a, t0, expires))
		wantErr(t, "spending twice", spend(s, ctx, a, t0.Add(time.Minute), expires), store.ErrConsumed)
		must(t, spend(s, ctx, b, t0, expires))
		must(t, spend(s, ctx, a, expires, expires.Add(10*time.Minute)))
		wantErr(t, "spending a renewed record again", spend(s, ctx, a, expires.Add(time.Minute), expires.Add(20*time.Minute)), store.ErrConsumed)
		c := sha256.Sum256([]byte("spent-c"))
		wantErr(t, "an expiry not after now", spend(s, ctx, c, t0, t0), store.ErrInvalid)
		// The refused spend recorded nothing: a spend of c before t0, while a record expiring at t0
		// would still count, succeeds.
		must(t, spend(s, ctx, c, t0.Add(-time.Minute), t0.Add(time.Minute)))
	}
}

// Whatever the interleaving, exactly one of many concurrent spends of one hash wins.
func concurrentSpendsHaveOneWinner(spend spendFunc) func(*testing.T, store.Store) {
	return func(t *testing.T, s store.Store) {
		h := sha256.Sum256([]byte("spent-a"))
		const n = 32
		errs := make([]error, n)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range n {
			wg.Go(func() {
				<-start
				errs[i] = spend(s, ctx, h, t0, t0.Add(10*time.Minute))
			})
		}
		close(start)
		wg.Wait()
		won := 0
		for _, err := range errs {
			switch {
			case err == nil:
				won++
			case !errors.Is(err, store.ErrConsumed):
				t.Fatalf("spend: %v", err)
			}
		}
		if won != 1 {
			t.Fatalf("%d spends won, want exactly 1", won)
		}
	}
}

func concurrentConsumeHasOneWinner(t *testing.T, s store.Store) {
	mustCreate(t, s, grant("g1", "tid:alice"))
	must(t, s.PutCode(ctx, pendingCode("g1")))
	const n = 32
	errs := make([]error, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			<-start
			_, errs[i] = s.ConsumeCode(ctx, "g1", t0)
		})
	}
	close(start)
	wg.Wait()
	wins := 0
	for _, err := range errs {
		switch {
		case err == nil:
			wins++
		case !errors.Is(err, store.ErrConsumed):
			t.Fatalf("loser got %v, want ErrConsumed", err)
		}
	}
	if wins != 1 {
		t.Fatalf("%d goroutines consumed the code, want exactly 1", wins)
	}
}

func expiredCodeIsNotFound(t *testing.T, s store.Store) {
	mustCreate(t, s, grant("g1", "tid:alice"))
	c := pendingCode("g1")
	must(t, s.PutCode(ctx, c))
	_, err := s.ConsumeCode(ctx, "g1", c.ExpiresAt)
	wantErr(t, "ConsumeCode at ExpiresAt", err, store.ErrNotFound)
	if _, err := s.ConsumeCode(ctx, "g1", c.ExpiresAt.Add(-tick)); err != nil {
		t.Fatalf("ConsumeCode just before ExpiresAt: %v (an expired attempt must not consume it)", err)
	}
	_, err = s.ConsumeCode(ctx, "g1", c.ExpiresAt.Add(time.Hour))
	wantErr(t, "consumed code after it expired", err, store.ErrNotFound)
}

func codeNeedsAGrantAndIsUniquePerGrant(t *testing.T, s store.Store) {
	wantErr(t, "PutCode for an unknown grant", s.PutCode(ctx, pendingCode("nope")), store.ErrNotFound)
	mustCreate(t, s, grant("g1", "tid:alice"))
	must(t, s.PutCode(ctx, pendingCode("g1")))
	wantErr(t, "second pending code", s.PutCode(ctx, pendingCode("g1")), store.ErrExists)
	_, err := s.ConsumeCode(ctx, "g1", t0)
	must(t, err)
	wantErr(t, "new code after the first was consumed", s.PutCode(ctx, pendingCode("g1")), store.ErrExists)
}

func refreshTokenRoundTripsAndIdleExpires(t *testing.T, s store.Store) {
	mustCreate(t, s, grant("g1", "tid:alice"))
	want := refresh("g1", 1)
	must(t, s.PutRefreshToken(ctx, want))
	must(t, s.PutRefreshToken(ctx, refresh("g1", 2)))
	got, err := s.RefreshToken(ctx, want.Hash, t0)
	must(t, err)
	if got.Hash != want.Hash || got.GrantID != want.GrantID || got.ClientID != want.ClientID ||
		!got.CreatedAt.Equal(want.CreatedAt) || !got.IdleExpiresAt.Equal(want.IdleExpiresAt) {
		t.Fatalf("RefreshToken = %+v, want %+v", got, want)
	}
	_, err = s.RefreshToken(ctx, sha256.Sum256([]byte("other")), t0)
	wantErr(t, "unknown hash", err, store.ErrNotFound)
	_, err = s.RefreshToken(ctx, want.Hash, want.IdleExpiresAt.In(otherZone))
	wantErr(t, "RefreshToken at IdleExpiresAt (in another zone)", err, store.ErrNotFound)
	if _, err := s.RefreshToken(ctx, want.Hash, want.IdleExpiresAt.Add(-tick)); err != nil {
		t.Fatalf("RefreshToken just before IdleExpiresAt: %v", err)
	}
}

func refreshTokenNeedsAGrantAndAUniqueHash(t *testing.T, s store.Store) {
	wantErr(t, "PutRefreshToken for an unknown grant", s.PutRefreshToken(ctx, refresh("nope", 1)), store.ErrNotFound)
	mustCreate(t, s, grant("g1", "tid:alice"))
	mustCreate(t, s, grant("g2", "tid:bob"))
	rt := refresh("g1", 1)
	must(t, s.PutRefreshToken(ctx, rt))
	dup := rt
	dup.GrantID = "g2"
	wantErr(t, "same hash again", s.PutRefreshToken(ctx, dup), store.ErrExists)
	if got, _ := s.RefreshToken(ctx, rt.Hash, t0); got.GrantID != "g1" {
		t.Fatalf("existing token overwritten: grant %q", got.GrantID)
	}
}

func revokeGrantDeletesItsRowsAndRecordsARevocation(t *testing.T, s store.Store) {
	mustCreate(t, s, grant("g1", "tid:alice"))
	mustCreate(t, s, grant("g2", "tid:alice"))
	for _, id := range []string{"g1", "g2"} {
		must(t, s.PutCode(ctx, pendingCode(id)))
		must(t, s.PutRefreshToken(ctx, refresh(id, 1)))
	}
	at := t0.Add(time.Minute)
	must(t, s.RevokeGrant(ctx, "g1", at))

	_, err := s.Grant(ctx, "g1")
	wantErr(t, "revoked grant", err, store.ErrNotFound)
	_, err = s.ConsumeCode(ctx, "g1", t0)
	wantErr(t, "code of a revoked grant", err, store.ErrNotFound)
	_, err = s.RefreshToken(ctx, refresh("g1", 1).Hash, t0)
	wantErr(t, "refresh token of a revoked grant", err, store.ErrNotFound)

	if _, err := s.Grant(ctx, "g2"); err != nil {
		t.Fatalf("other grant: %v", err)
	}
	if _, err := s.ConsumeCode(ctx, "g2", t0); err != nil {
		t.Fatalf("other grant's code: %v", err)
	}
	if _, err := s.RefreshToken(ctx, refresh("g2", 1).Hash, t0); err != nil {
		t.Fatalf("other grant's refresh token: %v", err)
	}
	revs, err := s.Revocations(ctx)
	must(t, err)
	if want := (store.Revocation{GrantID: "g1", Before: at, At: at}); len(revs) != 1 || !revEqual(revs[0], want) {
		t.Fatalf("revocations = %+v, want [%+v]", revs, want)
	}
}

func revokeUnknownGrantRecordsNothing(t *testing.T, s store.Store) {
	wantErr(t, "RevokeGrant of an unknown grant", s.RevokeGrant(ctx, "nope", t0), store.ErrNotFound)
	if revs, err := s.Revocations(ctx); err != nil || len(revs) != 0 {
		t.Fatalf("revocations = %+v, %v; want none", revs, err)
	}
}

func revokeSubjectCutsOffEarlierGrants(t *testing.T, s store.Store) {
	before := t0.Add(time.Hour)
	old, older := grant("old", "tid:alice"), grant("older", "tid:alice")
	newer := grant("newer", "tid:alice")
	newer.CreatedAt = before // not before the cut-off: kept
	other := grant("other", "tid:bob")
	for _, g := range []store.Grant{old, older, newer, other} {
		mustCreate(t, s, g)
		must(t, s.PutCode(ctx, pendingCode(g.ID)))
		must(t, s.PutRefreshToken(ctx, refresh(g.ID, 1)))
	}
	at := before.Add(time.Second)
	if n := revokeSubject(t, s, "tid:alice", before, at); n != 2 {
		t.Errorf("%d grants deleted, want the 2 from before the cut-off", n)
	}

	_, err := s.Grant(ctx, "old")
	wantErr(t, "grant before the cut-off", err, store.ErrNotFound)
	_, err = s.ConsumeCode(ctx, "old", t0)
	wantErr(t, "its code", err, store.ErrNotFound)
	_, err = s.RefreshToken(ctx, refresh("old", 1).Hash, t0)
	wantErr(t, "its refresh token", err, store.ErrNotFound)
	for _, id := range []string{"newer", "other"} {
		if _, err := s.Grant(ctx, id); err != nil {
			t.Fatalf("grant %s: %v", id, err)
		}
		if _, err := s.RefreshToken(ctx, refresh(id, 1).Hash, t0); err != nil {
			t.Fatalf("refresh token of %s: %v", id, err)
		}
	}
	if n := revokeSubject(t, s, "tid:nobody", before, at.Add(time.Second)); n != 0 {
		t.Errorf("%d grants deleted for a subject without any, want 0", n)
	}
	revs, err := s.Revocations(ctx)
	must(t, err)
	want := []store.Revocation{{Subject: "tid:alice", Before: before, At: at}, {Subject: "tid:nobody", Before: before, At: at.Add(time.Second)}}
	if len(revs) != 2 || !revEqual(revs[0], want[0]) || !revEqual(revs[1], want[1]) {
		t.Fatalf("revocations = %+v, want %+v (a cut-off is recorded even without grants)", revs, want)
	}
}

func revocationsAreOldestFirst(t *testing.T, s store.Store) {
	for i, at := range []time.Duration{3, 1, 2, 5} { // recorded out of order
		id := fmt.Sprintf("g%d", i)
		mustCreate(t, s, grant(id, "tid:alice"))
		must(t, s.RevokeGrant(ctx, id, t0.Add(at*time.Minute)))
	}
	revs, err := s.Revocations(ctx)
	must(t, err)
	var got []string
	for _, r := range revs {
		got = append(got, r.GrantID)
	}
	if want := []string{"g1", "g2", "g0", "g3"}; !slices.Equal(got, want) {
		t.Fatalf("Revocations = %v, want %v, oldest first", got, want)
	}
}

func cutOffRefusesLaterCreatedEarlierGrants(t *testing.T, s store.Store) {
	before := t0.Add(time.Hour)
	revokeSubject(t, s, "tid:alice", before.In(otherZone), before)
	inFlight := grant("in-flight", "tid:alice")
	inFlight.CreatedAt = before.Add(-tick) // the login started just before revoke-user
	_, _, err := s.CreateGrant(ctx, inFlight, 0)
	wantErr(t, "CreateGrant covered by a cut-off", err, store.ErrRevoked)
	if _, err := s.Grant(ctx, "in-flight"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("refused grant was stored: %v", err)
	}
	after := grant("after", "tid:alice")
	after.CreatedAt, after.ExpiresAt = before, before.Add(time.Hour) // not before the cut-off
	mustCreate(t, s, after)
	mustCreate(t, s, grant("other-user", "tid:bob"))

	// Once Collect drops the cut-off it no longer refuses: only retained cut-offs count.
	must(t, s.Collect(ctx, before.Add(store.CutOffRetention)))
	late := grant("late", "tid:alice")
	late.CreatedAt, late.ExpiresAt = before.Add(-time.Minute), before.Add(48*time.Hour)
	mustCreate(t, s, late)
}

// Whatever the interleaving, a grant created before the cut-off never survives it: either it is
// stored first and RevokeSubject deletes it, or CreateGrant sees the cut-off and refuses.
// Passing is not proof for SQL adapters: the write-skew window is narrow, so an adapter's own
// tests must also cover its per-subject lock or serialization retry (see Grants.CreateGrant).
func revokeSubjectAndCreateGrantNeverLeaveACoveredGrant(t *testing.T, s store.Store) {
	const rounds = 50
	before := t0.Add(time.Hour)
	var wg sync.WaitGroup
	for i := range rounds {
		subject := fmt.Sprintf("tid:user-%d", i)
		start := make(chan struct{})
		wg.Go(func() {
			<-start
			_, _, err := s.CreateGrant(ctx, grant(subject, subject), 0) // CreatedAt t0, before the cut-off
			if err != nil && !errors.Is(err, store.ErrRevoked) {
				t.Errorf("CreateGrant %s: %v", subject, err)
			}
		})
		wg.Go(func() {
			<-start
			if _, err := s.RevokeSubject(ctx, subject, before, before); err != nil {
				t.Errorf("RevokeSubject %s: %v", subject, err)
			}
		})
		close(start)
	}
	wg.Wait()
	for i := range rounds {
		id := fmt.Sprintf("tid:user-%d", i)
		if _, err := s.Grant(ctx, id); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("grant %s survived its subject's cut-off: %v", id, err)
		}
	}
}

func revokeAllCutsOffEveryEarlierGrant(t *testing.T, s store.Store) {
	before := t0.Add(time.Hour)
	newer := grant("newer", "tid:carol")
	newer.CreatedAt = before // not before the cut-off: kept
	for _, g := range []store.Grant{grant("alice", "tid:alice"), grant("bob", "tid:bob"), newer} {
		mustCreate(t, s, g)
		must(t, s.PutCode(ctx, pendingCode(g.ID)))
		must(t, s.PutRefreshToken(ctx, refresh(g.ID, 1)))
	}
	at := before.Add(time.Second)
	must(t, s.RevokeAll(ctx, before, at))
	for _, id := range []string{"alice", "bob"} {
		_, err := s.Grant(ctx, id)
		wantErr(t, "grant "+id+" before the cut-off", err, store.ErrNotFound)
		_, err = s.ConsumeCode(ctx, id, t0)
		wantErr(t, "its code", err, store.ErrNotFound)
		_, err = s.RefreshToken(ctx, refresh(id, 1).Hash, t0)
		wantErr(t, "its refresh token", err, store.ErrNotFound)
	}
	if _, err := s.Grant(ctx, "newer"); err != nil {
		t.Fatalf("grant created at the cut-off: %v", err)
	}
	revs, err := s.Revocations(ctx)
	must(t, err)
	if want := (store.Revocation{All: true, Before: before, At: at}); len(revs) != 1 || !revEqual(revs[0], want) {
		t.Fatalf("revocations = %+v, want one %+v", revs, want)
	}
}

func revokeAllRefusesLaterCreatedEarlierGrantsOfAnySubject(t *testing.T, s store.Store) {
	before := t0.Add(time.Hour)
	must(t, s.RevokeAll(ctx, before.In(otherZone), before))
	for _, subject := range []string{"tid:alice", "tid:someone-new"} {
		inFlight := grant("in-flight-"+subject, subject)
		inFlight.CreatedAt = before.Add(-tick) // a login that started just before revoke-all
		_, _, err := s.CreateGrant(ctx, inFlight, 0)
		wantErr(t, "CreateGrant for "+subject+" covered by revoke-all", err, store.ErrRevoked)
	}
	after := grant("after", "tid:alice")
	after.CreatedAt, after.ExpiresAt = before, before.Add(time.Hour)
	mustCreate(t, s, after)
}

// As for RevokeSubject: whatever the interleaving, a grant created before the cut-off never
// survives revoke-all.
func revokeAllAndCreateGrantNeverLeaveACoveredGrant(t *testing.T, s store.Store) {
	const rounds = 50
	before := t0.Add(time.Hour)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range rounds {
		id := fmt.Sprintf("tid:user-%d", i)
		wg.Go(func() {
			<-start
			_, _, err := s.CreateGrant(ctx, grant(id, id), 0) // CreatedAt t0, before the cut-off
			if err != nil && !errors.Is(err, store.ErrRevoked) {
				t.Errorf("CreateGrant %s: %v", id, err)
			}
		})
	}
	wg.Go(func() {
		<-start
		if err := s.RevokeAll(ctx, before, before); err != nil {
			t.Errorf("RevokeAll: %v", err)
		}
	})
	close(start)
	wg.Wait()
	for i := range rounds {
		id := fmt.Sprintf("tid:user-%d", i)
		if _, err := s.Grant(ctx, id); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("grant %s survived revoke-all: %v", id, err)
		}
	}
}

// Only RevokeAll revokes every subject. An empty subject is refused, records nothing and leaves
// every grant and every later login alone, so a zero value can never revoke everyone by mistake.
func anEmptySubjectRevokesNobody(t *testing.T, s store.Store) {
	mustCreate(t, s, grant("alice", "tid:alice"))
	_, err := s.RevokeSubject(ctx, "", t0.Add(time.Hour), t0.Add(time.Hour))
	wantErr(t, "RevokeSubject without a subject", err, store.ErrInvalid)
	if _, err := s.Grant(ctx, "alice"); err != nil {
		t.Fatalf("grant after a refused empty revocation: %v", err)
	}
	mustCreate(t, s, grant("bob", "tid:bob"))
	if revs, err := s.Revocations(ctx); err != nil || len(revs) != 0 {
		t.Fatalf("revocations = %+v, %v; want none", revs, err)
	}
}

func collectRemovesExpiredRowsOnly(t *testing.T, s store.Store) {
	now := t0.Add(10 * time.Minute)
	expired := grant("expired", "tid:alice")
	expired.ExpiresAt = now
	live := grant("live", "tid:alice")
	mustCreate(t, s, expired)
	mustCreate(t, s, live)
	must(t, s.PutRefreshToken(ctx, refresh("expired", 1)))
	expiring := pendingCode("live")
	expiring.ExpiresAt = now // the boundary: collected
	must(t, s.PutCode(ctx, expiring))
	consumedLive := grant("consumed", "tid:alice")
	mustCreate(t, s, consumedLive)
	usedCode := pendingCode("consumed")
	usedCode.ExpiresAt = now
	must(t, s.PutCode(ctx, usedCode))
	if _, err := s.ConsumeCode(ctx, "consumed", t0); err != nil {
		t.Fatal(err)
	}
	idle := refresh("live", 1)
	idle.IdleExpiresAt = now
	fresh := refresh("live", 2)
	must(t, s.PutRefreshToken(ctx, idle))
	must(t, s.PutRefreshToken(ctx, fresh))

	must(t, s.Collect(ctx, now.In(otherZone)))

	_, err := s.Grant(ctx, "expired")
	wantErr(t, "expired grant after Collect", err, store.ErrNotFound)
	_, err = s.RefreshToken(ctx, refresh("expired", 1).Hash, t0)
	wantErr(t, "refresh token of a collected grant", err, store.ErrNotFound)
	if _, err := s.Grant(ctx, "live"); err != nil {
		t.Fatalf("live grant collected: %v", err)
	}
	// Expired codes are gone, pending or consumed, so each grant can hold a new one.
	must(t, s.PutCode(ctx, pendingCode("live")))
	must(t, s.PutCode(ctx, pendingCode("consumed")))
	// The idle-expired token is gone, so its hash can be stored again; the fresh one stays.
	must(t, s.PutRefreshToken(ctx, idle))
	if _, err := s.RefreshToken(ctx, fresh.Hash, now); err != nil {
		t.Fatalf("live refresh token collected: %v", err)
	}
}

// A grant's revocation and a cut-off each go once their own retention has passed, at the boundary too:
// a cut-off also covers app-only tokens, which outlive byward's own.
func collectRemovesOldRevocations(t *testing.T, s store.Store) {
	now := t0.Add(2 * store.CutOffRetention)
	grantRow := func(at time.Time) {
		mustCreate(t, s, grant("g", "tid:carol"))
		must(t, s.RevokeGrant(ctx, "g", at))
	}
	userRow := func(at time.Time) { revokeSubject(t, s, "tid:alice", at, at) }
	allRow := func(at time.Time) { must(t, s.RevokeAll(ctx, at, at)) }
	for _, tc := range []struct {
		name string
		add  func(at time.Time)
		age  time.Duration
		kept bool
	}{
		{"a grant's within its retention", grantRow, store.GrantRevocationRetention - tick, true},
		{"a grant's at its retention", grantRow, store.GrantRevocationRetention, false},
		{"a user's past a grant's retention", userRow, store.GrantRevocationRetention + time.Second, true},
		{"a user's within its retention", userRow, store.CutOffRetention - tick, true},
		{"a user's at its retention", userRow, store.CutOffRetention, false},
		{"every user's past a grant's retention", allRow, store.GrantRevocationRetention + time.Second, true},
		{"every user's within its retention", allRow, store.CutOffRetention - tick, true},
		{"every user's at its retention", allRow, store.CutOffRetention, false},
	} {
		tc.add(now.Add(-tc.age))
		must(t, s.Collect(ctx, now))
		revs, err := s.Revocations(ctx)
		must(t, err)
		if kept := len(revs) == 1; kept != tc.kept || len(revs) > 1 {
			t.Fatalf("%s: revocations after Collect = %+v, want kept %v", tc.name, revs, tc.kept)
		}
		must(t, s.Collect(ctx, now.Add(store.CutOffRetention))) // empty for the next row
	}
}

func concurrentUseIsSafe(t *testing.T, s store.Store) {
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			id := fmt.Sprintf("g%d", i)
			if _, _, err := s.CreateGrant(ctx, grant(id, "tid:alice"), 0); err != nil {
				t.Error(err)
				return
			}
			check := func(what string, err error) {
				if err != nil {
					t.Errorf("%s %s: %v", what, id, err)
				}
			}
			check("PutCode", s.PutCode(ctx, pendingCode(id)))
			check("PutRefreshToken", s.PutRefreshToken(ctx, refresh(id, 1)))
			_, err := s.Grant(ctx, id)
			check("Grant", err)
			_, err = s.Revocations(ctx)
			check("Revocations", err)
			if i%2 == 0 {
				check("RevokeGrant", s.RevokeGrant(ctx, id, t0))
			}
			check("Collect", s.Collect(ctx, t0))
		})
	}
	wg.Wait()
	revs, err := s.Revocations(ctx)
	must(t, err)
	if len(revs) != 8 {
		t.Fatalf("%d revocations, want 8", len(revs))
	}
}

func revEqual(a, b store.Revocation) bool {
	return a.GrantID == b.GrantID && a.Subject == b.Subject && a.All == b.All && a.Before.Equal(b.Before) && a.At.Equal(b.At)
}

const grace = 30 * time.Second

func rotation(old, next store.RefreshToken, now time.Time) store.RotateRequest {
	next.CreatedAt = now
	return store.RotateRequest{Old: old.Hash, Next: next, Now: now, Grace: grace}
}

// A grant is stored unredeemed, whatever the caller's Redeemed says; RedeemGrant marks it redeemed
// and sets its expiry. An unknown grant is ErrNotFound and an expiry at CreatedAt is ErrInvalid, and
// neither changes the grant nor, under a cap, ends another.
func redeemGrantMarksTheGrantRedeemedSetsItsExpiryAndRefusesBadInput(t *testing.T, s store.Store) {
	redeemedAt(t, s, "g0", "tid:alice", -1) // the user's session in use, which a refused redemption leaves
	g := grant("g1", "tid:alice")
	g.ExpiresAt = t0.Add(10 * time.Minute) // a login whose code is not redeemed yet
	g.Redeemed = true
	if got := mustCreate(t, s, g); got.Redeemed {
		t.Fatal("CreateGrant returned the grant redeemed")
	}
	if got, err := s.Grant(ctx, "g1"); err != nil || got.Redeemed || !got.ExpiresAt.Equal(g.ExpiresAt) {
		t.Fatalf("the new grant = %+v, %v; want it unredeemed, expiring %v", got, err, g.ExpiresAt)
	}
	later := t0.Add(30 * 24 * time.Hour)
	_, err := s.RedeemGrant(ctx, "nope", t0, later, 1)
	wantErr(t, "RedeemGrant of an unknown grant", err, store.ErrNotFound)
	_, err = s.RedeemGrant(ctx, "g1", t0, g.CreatedAt, 1)
	wantErr(t, "RedeemGrant to CreatedAt", err, store.ErrInvalid)
	if got, _ := s.Grant(ctx, "g1"); got.Redeemed || !got.ExpiresAt.Equal(g.ExpiresAt) {
		t.Fatalf("after a refused RedeemGrant: %+v, want it unchanged", got)
	}
	if _, err := s.Grant(ctx, "g0"); err != nil {
		t.Fatalf("a refused RedeemGrant at a cap of 1 ended the other redeemed grant: %v", err)
	}
	if evicted, err := s.RedeemGrant(ctx, "g1", t0, later, 0); err != nil || evicted != nil {
		t.Fatalf("RedeemGrant: evicted %v, err %v; want neither", evicted, err)
	}
	if got, _ := s.Grant(ctx, "g1"); !got.Redeemed || !got.ExpiresAt.Equal(later) {
		t.Fatalf("redeemed grant = %+v, want it redeemed, expiring %v", got, later)
	}
}

// SetIdPTokens replaces a live grant's sealed IdP tokens with a copy; an unknown or revoked grant, or
// one whose tokens another refresh has replaced since, is ErrNotFound and nothing is written; empty
// tokens are ErrInvalid.
func setIdPTokensReplacesALiveGrantsTokensOnly(t *testing.T, s store.Store) {
	g := grant("g1", "tid:alice")
	mustCreate(t, s, g)
	fresh := []byte("refreshed-idp-tokens")
	must(t, s.SetIdPTokens(ctx, "g1", g.IdPTokens, fresh))
	fresh[0] = 'X'
	if got, _ := s.Grant(ctx, "g1"); string(got.IdPTokens) != "refreshed-idp-tokens" {
		t.Fatalf("IdPTokens = %q, want the replacement, as a copy", got.IdPTokens)
	}
	wantErr(t, "SetIdPTokens over tokens replaced since", s.SetIdPTokens(ctx, "g1", g.IdPTokens, []byte("older")), store.ErrNotFound)
	if got, _ := s.Grant(ctx, "g1"); string(got.IdPTokens) != "refreshed-idp-tokens" {
		t.Fatalf("IdPTokens = %q, want the ones stored first", got.IdPTokens)
	}
	held := []byte("refreshed-idp-tokens")
	wantErr(t, "SetIdPTokens without tokens", s.SetIdPTokens(ctx, "g1", held, nil), store.ErrInvalid)
	wantErr(t, "SetIdPTokens without the held tokens", s.SetIdPTokens(ctx, "g1", nil, []byte("t")), store.ErrInvalid)
	wantErr(t, "SetIdPTokens of an unknown grant", s.SetIdPTokens(ctx, "nope", held, []byte("t")), store.ErrNotFound)
	must(t, s.RevokeGrant(ctx, "g1", t0.Add(time.Minute)))
	wantErr(t, "SetIdPTokens of a revoked grant", s.SetIdPTokens(ctx, "g1", held, []byte("t")), store.ErrNotFound)
	wantErr(t, "the revoked grant after SetIdPTokens", func() error { _, err := s.Grant(ctx, "g1"); return err }(), store.ErrNotFound)
}

// Two replicas' refreshes read the same tokens, and each stores its own at once (#1247): exactly one
// is stored, and the other is ErrNotFound and leaves it as it is. A probabilistic smoke test for
// compare-then-write across lock sections.
func setIdPTokensFromTwoReplicasKeepsTheFirst(t *testing.T, s store.Store) {
	const rounds = 50
	for i := range rounds {
		id := fmt.Sprintf("g%d", i)
		g := grant(id, "tid:alice")
		mustCreate(t, s, g)
		start, errs := make(chan struct{}), make([]error, 2)
		var wg sync.WaitGroup
		for replica := range errs {
			wg.Go(func() {
				<-start
				errs[replica] = s.SetIdPTokens(ctx, id, g.IdPTokens, fmt.Appendf(nil, "replica-%d", replica))
			})
		}
		close(start)
		wg.Wait()
		first := slices.Index(errs, nil)
		if first < 0 || !errors.Is(errs[1-first], store.ErrNotFound) {
			t.Fatalf("%s: errors %v, want one nil and one ErrNotFound", id, errs)
		}
		if got, err := s.Grant(ctx, id); err != nil || string(got.IdPTokens) != fmt.Sprintf("replica-%d", first) {
			t.Fatalf("%s holds %q (%v), want replica %d's tokens", id, got.IdPTokens, err, first)
		}
	}
}

// Whatever the interleaving, SetIdPTokens never brings back a grant RevokeSubject deletes: it
// either lands first and the grant is then deleted, or it finds the grant gone (ErrNotFound).
// A probabilistic smoke test for check-then-act across lock sections; the guarantee is the
// sequential ErrNotFound case in setIdPTokensReplacesALiveGrantsTokensOnly.
func setIdPTokensAndRevokeSubjectNeverRestoreAGrant(t *testing.T, s store.Store) {
	const rounds = 50
	before := t0.Add(time.Hour)
	for i := range rounds {
		id := fmt.Sprintf("tid:user-%d", i)
		mustCreate(t, s, grant(id, id))
	}
	var wg sync.WaitGroup
	for i := range rounds {
		id := fmt.Sprintf("tid:user-%d", i)
		start := make(chan struct{})
		wg.Go(func() {
			<-start
			if err := s.SetIdPTokens(ctx, id, grant(id, id).IdPTokens, []byte("refreshed")); err != nil && !errors.Is(err, store.ErrNotFound) {
				t.Errorf("SetIdPTokens %s: %v", id, err)
			}
		})
		wg.Go(func() {
			<-start
			if _, err := s.RevokeSubject(ctx, id, before, before); err != nil {
				t.Errorf("RevokeSubject %s: %v", id, err)
			}
		})
		close(start)
	}
	wg.Wait()
	for i := range rounds {
		id := fmt.Sprintf("tid:user-%d", i)
		if _, err := s.Grant(ctx, id); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("grant %s survived its subject's revocation: %v", id, err)
		}
	}
}

func rotateMakesTheNextTokenCurrent(t *testing.T, s store.Store) {
	mustCreate(t, s, grant("g1", "tid:alice"))
	t1, t2 := refresh("g1", 1), refresh("g1", 2)
	must(t, s.PutRefreshToken(ctx, t1))
	at := t0.Add(time.Minute)
	req := rotation(t1, t2, at)
	req.IdPTokens = []byte("rotated-idp-tokens")
	must(t, s.RotateRefreshToken(ctx, req))

	old, err := s.RefreshToken(ctx, t1.Hash, at)
	must(t, err)
	if !old.RotatedAt.Equal(at) {
		t.Fatalf("old token RotatedAt = %v, want %v", old.RotatedAt, at)
	}
	cur, err := s.RefreshToken(ctx, t2.Hash, at)
	must(t, err)
	if !cur.RotatedAt.IsZero() || cur.Hash != t2.Hash || cur.GrantID != "g1" || cur.ClientID != t2.ClientID ||
		!cur.CreatedAt.Equal(at) || !cur.IdleExpiresAt.Equal(t2.IdleExpiresAt) {
		t.Fatalf("next token = %+v, want the requested one, current, for g1", cur)
	}
	if g, _ := s.Grant(ctx, "g1"); string(g.IdPTokens) != "rotated-idp-tokens" {
		t.Fatalf("IdP tokens = %q, want them replaced in the same step", g.IdPTokens)
	}
	// Without IdPTokens the grant keeps its own.
	must(t, s.RotateRefreshToken(ctx, rotation(t2, refresh("g1", 3), at.Add(time.Minute))))
	if g, _ := s.Grant(ctx, "g1"); string(g.IdPTokens) != "rotated-idp-tokens" {
		t.Fatalf("IdP tokens = %q after a rotation without new ones", g.IdPTokens)
	}
}

func retryWithinGraceRotatesTheSuccessor(t *testing.T, s store.Store) {
	mustCreate(t, s, grant("g1", "tid:alice"))
	t1, t2, t3, t4 := refresh("g1", 1), refresh("g1", 2), refresh("g1", 3), refresh("g1", 4)
	must(t, s.PutRefreshToken(ctx, t1))
	at := t0.Add(time.Minute)
	must(t, s.RotateRefreshToken(ctx, rotation(t1, t2, at)))
	// The response carrying t2 was lost; the client retries with t1 just inside the window.
	must(t, s.RotateRefreshToken(ctx, rotation(t1, t3, at.Add(grace-tick))))
	got, err := s.RefreshToken(ctx, t2.Hash, at)
	must(t, err)
	if got.RotatedAt.IsZero() {
		t.Fatal("t2 is still current after the retry; it must be rotated away")
	}
	got, err = s.RefreshToken(ctx, t3.Hash, at)
	must(t, err)
	if !got.RotatedAt.IsZero() {
		t.Fatal("t3 is not current after the retry")
	}
	// A second retry in the window also works, and the window is not extended by the retries: it
	// ends grace after the first rotation.
	must(t, s.RotateRefreshToken(ctx, rotation(t1, t4, at.Add(grace-tick))))
	wantErr(t, "retry at the end of the original window", s.RotateRefreshToken(ctx, rotation(t1, refresh("g1", 5), at.Add(grace))), store.ErrReused)
}

// With a grace, a retry whose clock reads before the rotation, as another replica's may, is still a
// retry.
func retryByAClockBehindTheRotationIsWithinTheGrace(t *testing.T, s store.Store) {
	mustCreate(t, s, grant("g1", "tid:alice"))
	t1, t3 := refresh("g1", 1), refresh("g1", 3)
	must(t, s.PutRefreshToken(ctx, t1))
	at := t0.Add(time.Minute)
	must(t, s.RotateRefreshToken(ctx, rotation(t1, refresh("g1", 2), at)))
	must(t, s.RotateRefreshToken(ctx, rotation(t1, t3, at.Add(-time.Second))))
	got, err := s.RefreshToken(ctx, t3.Hash, at)
	must(t, err)
	if !got.RotatedAt.IsZero() {
		t.Fatal("t3 is not current after the retry")
	}
}

// A grant holding MaxRotated rotated tokens ends at its next rotation, a retry within the grace
// included, as a reuse ends it (#1319). Only its own rotated tokens count, and only those whose idle
// lifetime has not passed: Collect may not have deleted the others yet.
func aRotationPastMaxRotatedRevokesTheGrant(t *testing.T, s store.Store) {
	const most = 2
	at := t0.Add(time.Minute)
	rotate := func(old, next store.RefreshToken, now time.Time, limit int) error {
		req := rotation(old, next, now)
		req.MaxRotated = limit
		return s.RotateRefreshToken(ctx, req)
	}
	// full is a grant that holds most rotated tokens and the current one, which it returns last.
	full := func(t *testing.T, g string) []store.RefreshToken {
		t.Helper()
		mustCreate(t, s, grant(g, "tid:alice"))
		toks := []store.RefreshToken{refresh(g, 1), refresh(g, 2), refresh(g, 3)}
		must(t, s.PutRefreshToken(ctx, toks[0]))
		must(t, rotate(toks[0], toks[1], at, most))
		must(t, rotate(toks[1], toks[2], at, most))
		return toks
	}
	full(t, "other") // its rotated tokens do not count for another grant
	for _, tc := range []struct {
		name string
		old  int // which of full's tokens is presented
	}{{"the current token", 2}, {"a retry within the grace", 1}} {
		t.Run(tc.name, func(t *testing.T) {
			g := "full-" + tc.name
			toks := full(t, g)
			now := at.Add(time.Second)
			wantErr(t, "the rotation at the limit", rotate(toks[tc.old], refresh(g, 4), now, most), store.ErrRotatedTooOften)
			_, err := s.Grant(ctx, g)
			wantErr(t, "the grant after it", err, store.ErrNotFound)
			_, err = s.RefreshToken(ctx, refresh(g, 4).Hash, now)
			wantErr(t, "the token it asked for", err, store.ErrNotFound)
			revs, err := s.Revocations(ctx)
			must(t, err)
			if !slices.ContainsFunc(revs, func(r store.Revocation) bool { return r.GrantID == g && r.At.Equal(now) }) {
				t.Fatalf("revocations %+v, want one of %s at %v", revs, g, now)
			}
		})
	}
	t.Run("a reuse is still a reuse", func(t *testing.T) {
		toks := full(t, "reused")
		wantErr(t, "the oldest token again", rotate(toks[0], refresh("reused", 4), at, most), store.ErrReused)
	})
	t.Run("without a limit", func(t *testing.T) {
		toks := full(t, "unlimited")
		must(t, rotate(toks[2], refresh("unlimited", 4), at, 0))
	})
	t.Run("idled out tokens do not count", func(t *testing.T) {
		const g = "idled"
		mustCreate(t, s, grant(g, "tid:alice"))
		one, two := refresh(g, 1), refresh(g, 2)
		one.IdleExpiresAt = at.Add(time.Minute)
		must(t, s.PutRefreshToken(ctx, one))
		must(t, rotate(one, two, at, most))
		must(t, rotate(two, refresh(g, 3), at, most))
		must(t, rotate(refresh(g, 3), refresh(g, 4), one.IdleExpiresAt, most)) // the first no longer counts
		wantErr(t, "with two that count", rotate(refresh(g, 4), refresh(g, 5), one.IdleExpiresAt, most), store.ErrRotatedTooOften)
	})
}

func reuseRevokesTheGrant(t *testing.T, s store.Store) {
	// again rotates a token, then presents it once more by a clock that differs from the rotation's by
	// after; below 0, one behind it.
	again := func(grace, after time.Duration) func(*testing.T, store.Store, string) (time.Time, error) {
		return func(t *testing.T, s store.Store, g string) (time.Time, error) {
			t1 := refresh(g, 1)
			must(t, s.PutRefreshToken(ctx, t1))
			req := rotation(t1, refresh(g, 2), t0.Add(time.Minute))
			req.Grace = grace
			must(t, s.RotateRefreshToken(ctx, req))
			req.Next, req.Now = refresh(g, 3), req.Now.Add(after)
			return req.Now, s.RotateRefreshToken(ctx, req)
		}
	}
	cases := []struct {
		name  string
		reuse func(t *testing.T, s store.Store, g string) (time.Time, error) // the reusing call's now
	}{
		{"at the end of the grace window", again(grace, grace)},
		{"an older token within the window", func(t *testing.T, s store.Store, g string) (time.Time, error) {
			t1, t2 := refresh(g, 1), refresh(g, 2)
			must(t, s.PutRefreshToken(ctx, t1))
			at := t0.Add(time.Minute)
			must(t, s.RotateRefreshToken(ctx, rotation(t1, t2, at)))
			must(t, s.RotateRefreshToken(ctx, rotation(t2, refresh(g, 3), at.Add(time.Second))))
			now := at.Add(2 * time.Second)
			return now, s.RotateRefreshToken(ctx, rotation(t1, refresh(g, 4), now))
		}},
		{"with no grace at all", again(0, 0)},
		{"with no grace, by a clock behind the rotation", again(0, -time.Second)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := "g-" + tc.name // one store for all cases: a grant each
			mustCreate(t, s, grant(g, "tid:alice"))
			reusedAt, err := tc.reuse(t, s, g)
			wantErr(t, "reuse", err, store.ErrReused)
			_, err = s.Grant(ctx, g)
			wantErr(t, "grant after reuse", err, store.ErrNotFound)
			revs, err := s.Revocations(ctx)
			must(t, err)
			// The reuse revokes the grant as RevokeGrant does: every token issued up to the reuse.
			// The cases share one store, so only this grant's revocations are counted.
			want := store.Revocation{GrantID: g, Before: reusedAt, At: reusedAt}
			var mine []store.Revocation
			for _, r := range revs {
				if r.GrantID == g {
					mine = append(mine, r)
				}
			}
			if len(mine) != 1 || !revEqual(mine[0], want) {
				t.Fatalf("revocations for %s = %+v, want [%+v]", g, mine, want)
			}
		})
	}
}

func rotateRefusesBadRequests(t *testing.T, s store.Store) {
	mustCreate(t, s, grant("g1", "tid:alice"))
	mustCreate(t, s, grant("g2", "tid:bob"))
	t1 := refresh("g1", 1)
	must(t, s.PutRefreshToken(ctx, t1))
	must(t, s.PutRefreshToken(ctx, refresh("g1", 9)))
	at := t0.Add(time.Minute)
	wantErr(t, "unknown token", s.RotateRefreshToken(ctx, rotation(refresh("g1", 5), refresh("g1", 6), at)), store.ErrNotFound)
	wantErr(t, "idle-expired token", s.RotateRefreshToken(ctx, rotation(t1, refresh("g1", 6), t1.IdleExpiresAt)), store.ErrNotFound)
	wantErr(t, "next for another grant", s.RotateRefreshToken(ctx, rotation(t1, refresh("g2", 6), at)), store.ErrInvalid)
	wantErr(t, "next hash already stored", s.RotateRefreshToken(ctx, rotation(t1, refresh("g1", 9), at)), store.ErrExists)
	got, err := s.RefreshToken(ctx, t1.Hash, at)
	must(t, err)
	if !got.RotatedAt.IsZero() {
		t.Fatal("a refused rotation changed the token")
	}
}

// A rotation never brings back a grant RevokeGrant ends: after the revocation it finds nothing
// (ErrNotFound) and stores nothing, and in a race it either lands first, and its new token goes with
// the grant, or finds the grant gone. The broker revokes beside a refresh in flight on this alone
// (#1176). The race is a smoke test, as setIdPTokensAndRevokeSubjectNeverRestoreAGrant's.
func rotateAndRevokeGrantNeverRestoreAGrant(t *testing.T, s store.Store) {
	at := t0.Add(time.Minute)
	ready := func(id string) store.RotateRequest {
		mustCreate(t, s, grant(id, "tid:alice"))
		old := refresh(id, 1)
		must(t, s.PutRefreshToken(ctx, old))
		req := rotation(old, refresh(id, 2), at)
		req.IdPTokens = []byte("refreshed")
		return req
	}
	wantGone := func(id string) {
		t.Helper()
		_, err := s.Grant(ctx, id)
		wantErr(t, "the revoked grant "+id, err, store.ErrNotFound)
		for n := 1; n <= 2; n++ {
			_, err := s.RefreshToken(ctx, refresh(id, n).Hash, at)
			wantErr(t, fmt.Sprintf("refresh token %d of the revoked grant %s", n, id), err, store.ErrNotFound)
		}
	}
	req := ready("revoked-first")
	must(t, s.RevokeGrant(ctx, "revoked-first", at))
	wantErr(t, "rotating a revoked grant's token", s.RotateRefreshToken(ctx, req), store.ErrNotFound)
	wantGone("revoked-first")

	for i := range 50 {
		id := fmt.Sprintf("raced-%d", i)
		req := ready(id)
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Go(func() {
			<-start
			if err := s.RotateRefreshToken(ctx, req); err != nil && !errors.Is(err, store.ErrNotFound) {
				t.Errorf("RotateRefreshToken %s: %v", id, err)
			}
		})
		wg.Go(func() {
			<-start
			if err := s.RevokeGrant(ctx, id, at); err != nil {
				t.Errorf("RevokeGrant %s: %v", id, err)
			}
		})
		close(start)
		wg.Wait()
		wantGone(id)
	}
}

// RotatedAt belongs to the store: a token stored with it set is still current.
func putRefreshTokenIgnoresRotatedAt(t *testing.T, s store.Store) {
	mustCreate(t, s, grant("g1", "tid:alice"))
	pre := refresh("g1", 7)
	pre.RotatedAt = t0
	must(t, s.PutRefreshToken(ctx, pre))
	got, err := s.RefreshToken(ctx, pre.Hash, t0)
	must(t, err)
	if !got.RotatedAt.IsZero() {
		t.Fatal("PutRefreshToken kept the caller's RotatedAt")
	}
}

func concurrentRotationWithoutGraceHasOneWinner(t *testing.T, s store.Store) {
	mustCreate(t, s, grant("g1", "tid:alice"))
	t1 := refresh("g1", 1)
	must(t, s.PutRefreshToken(ctx, t1))
	const n = 16
	errs := make([]error, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			<-start
			req := rotation(t1, refresh("g1", 100+i), t0.Add(time.Minute))
			req.Grace = 0
			errs[i] = s.RotateRefreshToken(ctx, req)
		})
	}
	close(start)
	wg.Wait()
	wins := 0
	for _, err := range errs {
		switch {
		case err == nil:
			wins++
		case !errors.Is(err, store.ErrReused) && !errors.Is(err, store.ErrNotFound):
			t.Fatalf("loser got %v, want ErrReused (or ErrNotFound once the grant is gone)", err)
		}
	}
	if wins != 1 {
		t.Fatalf("%d rotations of one token succeeded, want exactly 1", wins)
	}
}

func client(id string) store.Client {
	return store.Client{ID: id, Metadata: []byte(`{"client_name":"` + id + `"}`), CreatedAt: t0, ExpiresAt: t0.Add(90 * 24 * time.Hour)}
}

// createClient stores c with the cap max.
func createClient(t *testing.T, s store.Store, c store.Client, max int) {
	t.Helper()
	_, err := s.CreateClient(ctx, c, max)
	must(t, err)
}

func clientsEqual(a, b store.Client) bool {
	return a.ID == b.ID && bytes.Equal(a.Metadata, b.Metadata) && a.CreatedAt.Equal(b.CreatedAt) && a.UsedAt.Equal(b.UsedAt) && a.ExpiresAt.Equal(b.ExpiresAt)
}

func clientRoundTripsAsACopy(t *testing.T, s store.Store) {
	c := client("dcr-a")
	createClient(t, s, c, 0)
	c.Metadata[0] = 'X' // changing the caller's slice changes nothing stored
	got, err := s.Client(ctx, "dcr-a")
	must(t, err)
	if !clientsEqual(got, client("dcr-a")) || !got.UsedAt.IsZero() {
		t.Fatalf("client = %+v, want %+v", got, client("dcr-a"))
	}
	got.Metadata[0] = 'Y'
	if again, _ := s.Client(ctx, "dcr-a"); !clientsEqual(again, client("dcr-a")) {
		t.Fatalf("a returned slice changed the stored client: %+v", again)
	}
	_, err = s.Client(ctx, "nobody")
	wantErr(t, "unknown client", err, store.ErrNotFound)
}

func clientIDsAreUniqueAndIncompleteClientsInvalid(t *testing.T, s store.Store) {
	createClient(t, s, client("dcr-a"), 0)
	_, err := s.CreateClient(ctx, client("dcr-a"), 0)
	wantErr(t, "duplicate ID", err, store.ErrExists)
	for name, c := range map[string]store.Client{
		"no ID":                  {Metadata: []byte("{}"), CreatedAt: t0, ExpiresAt: t0.Add(time.Hour)},
		"no metadata":            {ID: "x", CreatedAt: t0, ExpiresAt: t0.Add(time.Hour)},
		"already used":           {ID: "x", Metadata: []byte("{}"), CreatedAt: t0, UsedAt: t0, ExpiresAt: t0.Add(time.Hour)},
		"expires at creation":    {ID: "x", Metadata: []byte("{}"), CreatedAt: t0, ExpiresAt: t0},
		"expires before created": {ID: "x", Metadata: []byte("{}"), CreatedAt: t0, ExpiresAt: t0.Add(-time.Second)},
	} {
		_, err := s.CreateClient(ctx, c, 0)
		wantErr(t, name, err, store.ErrInvalid)
	}
	_, err = s.Client(ctx, "x")
	wantErr(t, "the refused client", err, store.ErrNotFound)
}

// clientAt is client(id) registered n seconds after t0, for the same lifetime.
func clientAt(id string, n int) store.Client {
	c := client(id)
	c.CreatedAt = c.CreatedAt.Add(time.Duration(n) * time.Second)
	c.ExpiresAt = c.ExpiresAt.Add(time.Duration(n) * time.Second)
	return c
}

// storedClients are those of ids the store still holds.
func storedClients(t *testing.T, s store.Store, ids ...string) []string {
	t.Helper()
	var kept []string
	for _, id := range ids {
		_, err := s.Client(ctx, id)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			t.Fatal(err)
		}
		if err == nil {
			kept = append(kept, id)
		}
	}
	return kept
}

// At the cap, the oldest live client never used makes room for a new one; a used client never does
// (#1302). Each case registers its clients without a cap, marks some used, and then registers dcr-new,
// which reports exactly the clients that made room (#1343).
func createClientAtTheCapDeletesTheOldestUnused(t *testing.T, s store.Store) {
	longer := clientAt("dcr-a", 0)
	longer.ExpiresAt = longer.ExpiresAt.Add(time.Hour)
	for name, tc := range map[string]struct {
		stored []store.Client
		used   []string
		max    int
		want   error
		gone   []string
	}{
		"below the cap":                       {stored: []store.Client{clientAt("dcr-a", 0)}, max: 2},
		"the oldest, not the first by ID":     {stored: []store.Client{clientAt("dcr-a", 2), clientAt("dcr-b", 1), clientAt("dcr-c", 3)}, max: 3, gone: []string{"dcr-b"}},
		"the first to expire, though younger": {stored: []store.Client{longer, clientAt("dcr-b", 1)}, max: 2, gone: []string{"dcr-b"}},
		"of the same age, the first by ID":    {stored: []store.Client{clientAt("dcr-b", 1), clientAt("dcr-a", 1)}, max: 2, gone: []string{"dcr-a"}},
		"a used one stays, though older":      {stored: []store.Client{clientAt("dcr-a", 0), clientAt("dcr-b", 1)}, used: []string{"dcr-a"}, max: 2, gone: []string{"dcr-b"}},
		"all used":                            {stored: []store.Client{clientAt("dcr-a", 0), clientAt("dcr-b", 1)}, used: []string{"dcr-a", "dcr-b"}, max: 2, want: store.ErrFull},
		"over the cap":                        {stored: []store.Client{clientAt("dcr-a", 0), clientAt("dcr-b", 1), clientAt("dcr-c", 2)}, max: 2, gone: []string{"dcr-a", "dcr-b"}},
		"over the cap, too few unused": {stored: []store.Client{clientAt("dcr-a", 0), clientAt("dcr-b", 1), clientAt("dcr-c", 2)}, used: []string{"dcr-b", "dcr-c"},
			max: 2, want: store.ErrFull},
		"no cap": {stored: []store.Client{clientAt("dcr-a", 0), clientAt("dcr-b", 1)}, max: 0},
	} {
		t.Run(name, func(t *testing.T) {
			must(t, s.Collect(ctx, t0.Add(365*24*time.Hour))) // the case before's clients expired
			var want, ids []string
			for _, c := range tc.stored {
				createClient(t, s, c, 0)
				ids = append(ids, c.ID)
				if !slices.Contains(tc.gone, c.ID) {
					want = append(want, c.ID)
				}
			}
			for _, id := range tc.used {
				must(t, s.UseClient(ctx, id, t0.Add(time.Minute), t0, 0))
			}
			evicted, err := s.CreateClient(ctx, clientAt("dcr-new", 60), tc.max)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err %v, want %v", err, tc.want)
			}
			slices.Sort(evicted) // in no particular order
			if !slices.Equal(evicted, tc.gone) {
				t.Fatalf("evicted %v, want %v", evicted, tc.gone)
			}
			if err == nil {
				want = append(want, "dcr-new")
			}
			if got := storedClients(t, s, append(ids, "dcr-new")...); !slices.Equal(got, want) {
				t.Fatalf("stored %v, want %v", got, want)
			}
		})
	}
}

// Only clients that are still live at the new client's CreatedAt count towards the cap, and an
// expired one makes no room.
func createClientCountsOnlyLiveClientsTowardsTheCap(t *testing.T, s store.Store) {
	old := client("dcr-old")
	old.CreatedAt, old.ExpiresAt = t0.Add(-2*time.Hour), t0 // expired exactly at t0: not live
	createClient(t, s, old, 0)
	createClient(t, s, client("dcr-a"), 2)
	createClient(t, s, client("dcr-b"), 2)
	all := []string{"dcr-old", "dcr-a", "dcr-b", "dcr-c"}
	if got := storedClients(t, s, all...); !slices.Equal(got, all[:3]) {
		t.Fatalf("stored %v, want %v: an expired client counts towards the cap", got, all[:3])
	}
	createClient(t, s, client("dcr-c"), 2)
	if got, want := storedClients(t, s, all...), []string{"dcr-old", "dcr-b", "dcr-c"}; !slices.Equal(got, want) {
		t.Fatalf("stored %v, want %v: a live client makes room, not the expired one", got, want)
	}
}

// Concurrent registrations over a cap that used clients partly fill: every one succeeds, exactly max
// clients are left, the used ones among them, and each of the others was reported evicted once.
func concurrentCreateClientNeverExceedsTheCap(t *testing.T, s store.Store) {
	const n, max, used = 32, 5, 2
	var ids []string
	for i := range used {
		c := clientAt(fmt.Sprintf("dcr-used-%d", i), -60)
		createClient(t, s, c, max)
		must(t, s.UseClient(ctx, c.ID, t0, t0, 0))
		ids = append(ids, c.ID)
	}
	errs, evicted := make([]error, n), make([][]string, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		id := fmt.Sprintf("dcr-%d", i)
		ids = append(ids, id)
		wg.Go(func() {
			<-start
			evicted[i], errs[i] = s.CreateClient(ctx, client(id), max)
		})
	}
	close(start)
	wg.Wait()
	must(t, errors.Join(errs...))
	got := storedClients(t, s, ids...)
	if len(got) != max || !slices.Equal(got[:used], ids[:used]) {
		t.Fatalf("stored %v, want exactly %d, %v among them", got, max, ids[:used])
	}
	all := append(slices.Concat(evicted...), got...)
	slices.Sort(all)
	slices.Sort(ids)
	if !slices.Equal(all, ids) {
		t.Fatalf("stored or reported evicted: %v, want each of %v once", all, ids)
	}
}

// A use racing with the registration that would delete the client: a use that succeeds keeps it.
func aClientMarkedUsedIsNotDeletedByAConcurrentRegistration(t *testing.T, s store.Store) {
	for i := range 20 {
		old, next := clientAt(fmt.Sprintf("dcr-%d-old", i), 2*i), clientAt(fmt.Sprintf("dcr-%d-new", i), 2*i+1)
		createClient(t, s, old, 0)
		var useErr, createErr error
		start := make(chan struct{})
		var wg sync.WaitGroup
		calls := []func(){
			func() { <-start; useErr = s.UseClient(ctx, old.ID, next.CreatedAt, old.ExpiresAt, 0) },
			func() { <-start; _, createErr = s.CreateClient(ctx, next, i+1) }, // i used clients are left from the rounds before
		}
		if i%2 == 1 {
			slices.Reverse(calls) // the one started last tends to run first
		}
		for _, call := range calls {
			wg.Go(call)
		}
		close(start)
		wg.Wait()
		got := storedClients(t, s, old.ID, next.ID)
		switch {
		case useErr == nil && errors.Is(createErr, store.ErrFull) && slices.Equal(got, []string{old.ID}):
		case errors.Is(useErr, store.ErrNotFound) && createErr == nil && slices.Equal(got, []string{next.ID}):
			must(t, s.UseClient(ctx, next.ID, next.CreatedAt, next.ExpiresAt, 0))
		default:
			t.Fatalf("round %d: use %v, registration %v, stored %v", i, useErr, createErr, got)
		}
	}
}

// grantAt is grant(id, subject) created n seconds after t0.
func grantAt(id, subject string, n int) store.Grant {
	g := grant(id, subject)
	g.CreatedAt = t0.Add(time.Duration(n) * time.Second)
	return g
}

// A new grant past the cap ends its subject's oldest live unredeemed grant as of the new grant's
// creation: its code and refresh tokens go and a revocation refuses its access tokens, but the user's
// consent stays, and another subject's grant, older still, is not touched. Within the cap nothing is
// evicted.
func createGrantEvictsTheSubjectsOldestUnredeemedGrantPastTheCap(t *testing.T, s store.Store) {
	const limit = 3
	mustCreate(t, s, grantAt("b1", "tid:bob", -1))
	for i, id := range []string{"g1", "g2", "g3"} {
		if _, evicted, err := s.CreateGrant(ctx, grantAt(id, "tid:alice", i), limit); err != nil || evicted != nil {
			t.Fatalf("CreateGrant(%s) within the cap: evicted %v, err %v; want neither", id, evicted, err)
		}
	}
	must(t, s.PutCode(ctx, pendingCode("g1")))
	must(t, s.PutRefreshToken(ctx, refresh("g1", 1)))
	c := consent("g1", "tid:alice", "https://app.example/cb")
	must(t, s.RememberConsent(ctx, c))
	g4 := grantAt("g4", "tid:alice", 3)
	_, evicted, err := s.CreateGrant(ctx, g4, limit)
	must(t, err)
	if !slices.Equal(evicted, []string{"g1"}) {
		t.Fatalf("evicted %v, want [g1], alice's oldest", evicted)
	}
	_, err = s.Grant(ctx, "g1")
	wantErr(t, "the evicted grant", err, store.ErrNotFound)
	_, err = s.ConsumeCode(ctx, "g1", t0)
	wantErr(t, "the evicted grant's code", err, store.ErrNotFound)
	_, err = s.RefreshToken(ctx, refresh("g1", 1).Hash, t0)
	wantErr(t, "the evicted grant's refresh token", err, store.ErrNotFound)
	for _, id := range []string{"g2", "g3", "g4", "b1"} {
		if _, err := s.Grant(ctx, id); err != nil {
			t.Fatalf("grant %s: %v, want it kept", id, err)
		}
	}
	revs, err := s.Revocations(ctx)
	must(t, err)
	if want := (store.Revocation{GrantID: "g1", Before: g4.CreatedAt, At: g4.CreatedAt}); len(revs) != 1 || !revEqual(revs[0], want) {
		t.Fatalf("revocations = %+v, want [%+v]", revs, want)
	}
	if !remembered(t, s, c) {
		t.Fatal("evicting a grant forgot its user's consent")
	}
}

// Only live unredeemed grants count: one that has expired by the new grant's creation neither counts nor is
// evicted. A tie on CreatedAt evicts the lower ID first, whatever the order of creation. Past the cap
// (as after a lower one), every grant down to one below it goes, oldest first. A cap of 0 is none.
func createGrantCountsLiveUnredeemedGrantsAndEvictsOldestFirst(t *testing.T, s store.Store) {
	expired := grantAt("a0", "tid:alice", 0)
	expired.ExpiresAt = t0.Add(10 * time.Second) // expired exactly when a4 is created: not live
	mustCreate(t, s, expired)
	mustCreate(t, s, grantAt("a2", "tid:alice", 1))
	mustCreate(t, s, grantAt("a1", "tid:alice", 1))
	mustCreate(t, s, grantAt("a3", "tid:alice", 2))
	_, evicted, err := s.CreateGrant(ctx, grantAt("a4", "tid:alice", 10), 2)
	must(t, err)
	if !slices.Equal(evicted, []string{"a1", "a2"}) {
		t.Fatalf("evicted %v, want [a1 a2]: three live grants, a cap of 2, a1 before a2 on the tie", evicted)
	}
	for _, id := range []string{"a1", "a2"} {
		_, err := s.Grant(ctx, id)
		wantErr(t, "evicted grant "+id, err, store.ErrNotFound)
	}
	if _, err := s.Grant(ctx, "a3"); err != nil {
		t.Fatalf("a3, within the cap: %v, want it kept", err)
	}
	if _, err := s.Grant(ctx, "a0"); err != nil {
		t.Fatalf("the expired grant: %v, want it left for Collect", err)
	}
	if _, evicted, err := s.CreateGrant(ctx, grantAt("a5", "tid:alice", 11), 0); err != nil || evicted != nil {
		t.Fatalf("a cap of 0: evicted %v, err %v; want neither", evicted, err)
	}
}

// The cap is on grants that hold IdP tokens (a sign-in's): a grant without them (an ID-JAG's) is not
// capped, never counts toward the cap of one that holds them, and is never evicted, however old.
func aGrantWithoutIdPTokensIsNeitherCappedNorCounted(t *testing.T, s store.Store) {
	tokenless := func(id string, n int) store.Grant {
		g := grantAt(id, "tid:alice", n)
		g.IdPTokens = nil
		return g
	}
	mustCreate(t, s, tokenless("j0", 0)) // the oldest of all
	mustCreate(t, s, grantAt("s1", "tid:alice", 1))
	mustCreate(t, s, grantAt("s2", "tid:alice", 2))
	for i, id := range []string{"j1", "j2", "j3"} {
		if _, evicted, err := s.CreateGrant(ctx, tokenless(id, 3+i), 2); err != nil || evicted != nil {
			t.Fatalf("a grant without IdP tokens at the cap: evicted %v, err %v; want neither", evicted, err)
		}
	}
	_, evicted, err := s.CreateGrant(ctx, grantAt("s3", "tid:alice", 10), 2)
	must(t, err)
	if !slices.Equal(evicted, []string{"s1"}) {
		t.Fatalf("evicted %v, want [s1]: the oldest sign-in, not the older grants without IdP tokens", evicted)
	}
	for _, id := range []string{"j0", "j1", "j2", "j3", "s2", "s3"} {
		if _, err := s.Grant(ctx, id); err != nil {
			t.Fatalf("grant %s: %v, want it kept", id, err)
		}
	}
}

// Concurrent sign-ins of one subject at the cap never leave more than the cap live: each counts the
// grants the others stored, and no grant is evicted twice.
func concurrentCreateGrantNeverLeavesMoreThanTheCap(t *testing.T, s store.Store) {
	const n, limit = 32, 5
	var ids []string
	for i := range limit - 1 {
		ids = append(ids, fmt.Sprintf("old-%d", i))
		mustCreate(t, s, grantAt(ids[i], "tid:alice", i))
	}
	evicted := make([][]string, n)
	errs := make([]error, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		ids = append(ids, fmt.Sprintf("new-%d", i))
		wg.Go(func() {
			<-start
			_, evicted[i], errs[i] = s.CreateGrant(ctx, grantAt(fmt.Sprintf("new-%d", i), "tid:alice", 100+i), limit)
		})
	}
	close(start)
	wg.Wait()
	gone := map[string]bool{}
	for i, err := range errs {
		must(t, err)
		for _, id := range evicted[i] {
			if gone[id] {
				t.Fatalf("grant %s evicted twice", id)
			}
			gone[id] = true
		}
	}
	live := 0
	for _, id := range ids {
		_, err := s.Grant(ctx, id)
		switch {
		case err == nil:
			live++
		case !errors.Is(err, store.ErrNotFound):
			t.Fatal(err)
		case !gone[id]:
			t.Fatalf("grant %s is gone but no call evicted it", id)
		}
	}
	if live != limit || len(gone) != len(ids)-limit {
		t.Fatalf("%d live and %d evicted of %d, want %d live", live, len(gone), len(ids), limit)
	}
}

// redeemedAt is grantAt's grant, created and then redeemed with no cap, so it lives 30 days from t0.
func redeemedAt(t *testing.T, s store.Store, id, subject string, n int) {
	t.Helper()
	mustCreate(t, s, grantAt(id, subject, n))
	if _, err := s.RedeemGrant(ctx, id, t0, t0.Add(30*24*time.Hour), 0); err != nil {
		t.Fatalf("RedeemGrant(%s): %v", id, err)
	}
}

// A sign-in's cap counts and ends only unredeemed grants (#1179): sign-ins nobody redeems, however
// many, never end a redeemed grant, even one older than every unredeemed one.
func aSignInNeverCountsOrEvictsARedeemedGrant(t *testing.T, s store.Store) {
	for i, id := range []string{"r1", "r2", "r3"} {
		redeemedAt(t, s, id, "tid:alice", i)
	}
	for i, id := range []string{"p1", "p2"} {
		if _, evicted, err := s.CreateGrant(ctx, grantAt(id, "tid:alice", 10+i), 2); err != nil || evicted != nil {
			t.Fatalf("CreateGrant(%s) with three redeemed grants and a cap of 2: evicted %v, err %v; want neither", id, evicted, err)
		}
	}
	_, evicted, err := s.CreateGrant(ctx, grantAt("p3", "tid:alice", 12), 2)
	must(t, err)
	if !slices.Equal(evicted, []string{"p1"}) {
		t.Fatalf("evicted %v, want [p1]: the oldest unredeemed grant, not the older redeemed ones", evicted)
	}
	for _, id := range []string{"r1", "r2", "r3", "p2", "p3"} {
		if _, err := s.Grant(ctx, id); err != nil {
			t.Fatalf("grant %s: %v, want it kept", id, err)
		}
	}
}

// A redemption past the cap ends its subject's oldest live redeemed grant as of the redemption, as a
// sign-in's cap does: an unredeemed grant, older still, is neither counted nor ended, nor is a
// redeemed grant expired by then, one without IdP tokens, or another subject's. Within the cap
// nothing is evicted. Redeeming a grant without IdP tokens caps nothing; a cap of 0 is none.
func redeemGrantEvictsTheSubjectsOldestRedeemedGrantPastTheCap(t *testing.T, s store.Store) {
	at := t0.Add(time.Hour)
	mustCreate(t, s, grantAt("p0", "tid:alice", -2)) // unredeemed, the oldest of all
	expired := grantAt("x0", "tid:alice", -1)
	mustCreate(t, s, expired)
	if _, err := s.RedeemGrant(ctx, "x0", t0, at, 0); err != nil { // redeemed, expired exactly at the redemption: not live
		t.Fatal(err)
	}
	tokenless := grantAt("j0", "tid:alice", -1)
	tokenless.IdPTokens = nil
	mustCreate(t, s, tokenless)
	if _, err := s.RedeemGrant(ctx, "j0", t0, at.Add(time.Hour), 0); err != nil {
		t.Fatal(err)
	}
	redeemedAt(t, s, "b1", "tid:bob", -1)
	for i, id := range []string{"r1", "r2", "r3"} {
		mustCreate(t, s, grantAt(id, "tid:alice", i))
	}
	for _, id := range []string{"r1", "r2"} {
		if evicted, err := s.RedeemGrant(ctx, id, at, at.Add(time.Hour), 2); err != nil || evicted != nil {
			t.Fatalf("RedeemGrant(%s) within the cap: evicted %v, err %v; want neither", id, evicted, err)
		}
	}
	evicted, err := s.RedeemGrant(ctx, "r3", at, at.Add(time.Hour), 2)
	must(t, err)
	if !slices.Equal(evicted, []string{"r1"}) {
		t.Fatalf("evicted %v, want [r1], alice's oldest live redeemed grant", evicted)
	}
	_, err = s.Grant(ctx, "r1")
	wantErr(t, "the evicted grant", err, store.ErrNotFound)
	for _, id := range []string{"p0", "x0", "j0", "b1", "r2", "r3"} {
		if _, err := s.Grant(ctx, id); err != nil {
			t.Fatalf("grant %s: %v, want it kept", id, err)
		}
	}
	revs, err := s.Revocations(ctx)
	must(t, err)
	if want := (store.Revocation{GrantID: "r1", Before: at, At: at}); len(revs) != 1 || !revEqual(revs[0], want) {
		t.Fatalf("revocations = %+v, want [%+v]", revs, want)
	}
	// A grant redeemed again counts once: r2 and r3 are the two at the cap, so nothing goes.
	if evicted, err := s.RedeemGrant(ctx, "r3", at, at.Add(2*time.Hour), 2); err != nil || evicted != nil {
		t.Fatalf("redeeming r3 again at the cap: evicted %v, err %v; want neither", evicted, err)
	}
	tokenless.ID = "j1"
	mustCreate(t, s, tokenless)
	if evicted, err := s.RedeemGrant(ctx, "j1", at, at.Add(time.Hour), 1); err != nil || evicted != nil {
		t.Fatalf("redeeming a grant without IdP tokens at a cap of 1: evicted %v, err %v; want neither", evicted, err)
	}
	mustCreate(t, s, grantAt("r4", "tid:alice", 4))
	if evicted, err := s.RedeemGrant(ctx, "r4", at, at.Add(time.Hour), 0); err != nil || evicted != nil {
		t.Fatalf("a cap of 0: evicted %v, err %v; want neither", evicted, err)
	}
}

// Concurrent redemptions of one subject at the cap never leave more than the cap redeemed and live:
// each counts the grants the others redeemed, and no grant is evicted twice. The fan-out and the
// tally are concurrentCreateGrantNeverLeavesMoreThanTheCap's: change both.
func concurrentRedeemGrantNeverLeavesMoreThanTheCap(t *testing.T, s store.Store) {
	const n, limit = 32, 5
	var ids []string
	for i := range limit - 1 {
		ids = append(ids, fmt.Sprintf("old-%d", i))
		redeemedAt(t, s, ids[i], "tid:alice", i)
	}
	for i := range n {
		ids = append(ids, fmt.Sprintf("new-%d", i))
		mustCreate(t, s, grantAt(fmt.Sprintf("new-%d", i), "tid:alice", 100+i))
	}
	evicted := make([][]string, n)
	errs := make([]error, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			<-start
			evicted[i], errs[i] = s.RedeemGrant(ctx, fmt.Sprintf("new-%d", i), t0, t0.Add(time.Hour), limit)
		})
	}
	close(start)
	wg.Wait()
	gone := map[string]bool{}
	for i, err := range errs {
		must(t, err)
		for _, id := range evicted[i] {
			if gone[id] {
				t.Fatalf("grant %s evicted twice", id)
			}
			gone[id] = true
		}
	}
	live := 0
	for _, id := range ids {
		_, err := s.Grant(ctx, id)
		switch {
		case err == nil:
			live++
		case !errors.Is(err, store.ErrNotFound):
			t.Fatal(err)
		case !gone[id]:
			t.Fatalf("grant %s is gone but no call evicted it", id)
		}
	}
	if live != limit || len(gone) != len(ids)-limit {
		t.Fatalf("%d live and %d evicted of %d, want %d live", live, len(gone), len(ids), limit)
	}
}

func useClientMarksUseAndExtendsWithoutShortening(t *testing.T, s store.Store) {
	c := client("dcr-a")
	createClient(t, s, c, 0)
	day := 24 * time.Hour
	used := t0.Add(time.Hour)
	// The first use is recorded even when the expiry does not move.
	must(t, s.UseClient(ctx, "dcr-a", used, c.ExpiresAt.Add(time.Hour), day))
	got, _ := s.Client(ctx, "dcr-a")
	if !got.UsedAt.Equal(used) || !got.ExpiresAt.Equal(c.ExpiresAt) {
		t.Fatalf("after the first use: used %v, expires %v; want %v, %v (an hour is less than the minimum extension)", got.UsedAt, got.ExpiresAt, used, c.ExpiresAt)
	}
	// A later use keeps the first UsedAt and extends by at least the minimum.
	must(t, s.UseClient(ctx, "dcr-a", used.Add(day), c.ExpiresAt.Add(day), day))
	got, _ = s.Client(ctx, "dcr-a")
	if !got.UsedAt.Equal(used) || !got.ExpiresAt.Equal(c.ExpiresAt.Add(day)) {
		t.Fatalf("after a day: used %v, expires %v; want %v, %v", got.UsedAt, got.ExpiresAt, used, c.ExpiresAt.Add(day))
	}
	// It never shortens.
	must(t, s.UseClient(ctx, "dcr-a", used.Add(2*day), t0.Add(time.Hour), 0))
	if again, _ := s.Client(ctx, "dcr-a"); !again.ExpiresAt.Equal(c.ExpiresAt.Add(day)) {
		t.Fatalf("expiry shortened to %v", again.ExpiresAt)
	}
	wantErr(t, "unknown client", s.UseClient(ctx, "nobody", t0, t0, 0), store.ErrNotFound)
}

func collectRemovesExpiredClientsAndClientsUnusedForTheirFirstDay(t *testing.T, s store.Store) {
	now := t0.Add(store.UnusedClientLifetime)
	fresh := client("dcr-fresh")
	fresh.CreatedAt = now.Add(-time.Second) // never used, but younger than the limit
	expired := client("dcr-expired")
	expired.ExpiresAt = now
	for _, c := range []store.Client{client("dcr-unused"), client("dcr-used"), fresh, expired} {
		createClient(t, s, c, 0)
	}
	must(t, s.UseClient(ctx, "dcr-used", t0.Add(time.Minute), t0, 0))
	must(t, s.UseClient(ctx, "dcr-expired", t0.Add(time.Minute), t0, 0))
	must(t, s.Collect(ctx, now))
	for id, kept := range map[string]bool{"dcr-unused": false, "dcr-expired": false, "dcr-used": true, "dcr-fresh": true} {
		_, err := s.Client(ctx, id)
		if (err == nil) != kept {
			t.Errorf("%s: err %v, want kept %v", id, err, kept)
		}
	}
}

// consent is alice's remembered Allow of client-<grantID>, matching grant(grantID, subject).
func consent(grantID, subject, redirect string) store.Consent {
	return store.Consent{Key: store.ConsentKey{Issuer: "https://idp.example/v2.0", Subject: subject, ClientID: "client-" + grantID,
		Redirect: redirect, Resource: "https://mcp.example.com/mcp"}, Scopes: []string{"mcp"}, ApprovedAt: t0, ExpiresAt: t0.Add(30 * 24 * time.Hour)}
}

func remembered(t *testing.T, s store.Store, c store.Consent) bool {
	t.Helper()
	_, err := s.Consent(ctx, c.Key)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	return err == nil
}

func consentRoundTripsAsACopyAndIsReplaced(t *testing.T, s store.Store) {
	c := consent("g1", "tid:alice", "https://app.example/cb")
	c.Scopes = []string{"mcp", "offline_access"}
	must(t, s.RememberConsent(ctx, c))
	c.Scopes[0] = "changed"
	got, err := s.Consent(ctx, c.Key)
	must(t, err)
	if !slices.Equal(got.Scopes, []string{"mcp", "offline_access"}) || !got.ApprovedAt.Equal(t0) || !got.ExpiresAt.Equal(c.ExpiresAt) || got.Key != c.Key {
		t.Fatalf("consent = %+v", got)
	}
	got.Scopes[0] = "changed"
	if again, _ := s.Consent(ctx, c.Key); again.Scopes[0] != "mcp" {
		t.Fatal("a returned consent shares its scopes with the store")
	}
	// A new Allow for the same key replaces the scopes and the lifetime: older approvals never
	// outlive their own 30 days.
	later := consent("g1", "tid:alice", "https://app.example/cb")
	later.ApprovedAt, later.ExpiresAt = t0.Add(time.Hour), t0.Add(time.Hour+30*24*time.Hour)
	must(t, s.RememberConsent(ctx, later))
	if got, _ := s.Consent(ctx, c.Key); !slices.Equal(got.Scopes, []string{"mcp"}) || !got.ApprovedAt.Equal(later.ApprovedAt) || !got.ExpiresAt.Equal(later.ExpiresAt) {
		t.Fatalf("replaced consent = %+v", got)
	}
	other := c.Key
	other.Redirect = "https://app.example/other"
	if _, err := s.Consent(ctx, other); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("another redirect key: %v, want ErrNotFound", err)
	}
}

// A consent's RecordsLifetime mark (#363) is stored with it, and a new Allow for the same key sets
// it like the other fields, in both directions.
func consentKeepsItsLifetimeMarkUntilReplaced(t *testing.T, s store.Store) {
	c := consent("g1", "tid:alice", "https://app.example/cb")
	for i, mark := range []bool{false, true, true, false} {
		c.RecordsLifetime = mark
		// Sub-second, as a real Allow's time is: the mark must keep the stored precision.
		at := t0.Add(time.Duration(i)*time.Hour + 123456*time.Microsecond)
		c.ApprovedAt, c.ExpiresAt = at, at.Add(30*24*time.Hour)
		must(t, s.RememberConsent(ctx, c))
		got, err := s.Consent(ctx, c.Key)
		must(t, err)
		if got.RecordsLifetime != mark {
			t.Fatalf("write %d: RecordsLifetime = %v, want %v", i, got.RecordsLifetime, mark)
		}
	}
}

// A consent's Lifetime (#727) is stored with it, and a new Allow for the same key sets it like the
// other fields, in both directions. A write that records none (zero, as from before #727) reads as
// 720 h, the longest page a binary before #722 showed, and never as the lifetime it replaced.
func consentKeepsTheLifetimeItsPageShowedUntilReplaced(t *testing.T, s store.Store) {
	c := consent("g1", "tid:alice", "https://app.example/cb")
	for i, w := range []struct{ write, read time.Duration }{
		{0, 30 * 24 * time.Hour},
		{89 * 24 * time.Hour, 89 * 24 * time.Hour},
		{0, 30 * 24 * time.Hour},
		{5 * time.Minute, 5 * time.Minute},
		{7 * 24 * time.Hour, 7 * 24 * time.Hour},
	} {
		c.Lifetime = w.write
		at := t0.Add(time.Duration(i)*time.Hour + 123456*time.Microsecond) // sub-second, as a real Allow's time is
		c.ApprovedAt, c.ExpiresAt = at, at.Add(30*24*time.Hour)
		must(t, s.RememberConsent(ctx, c))
		got, err := s.Consent(ctx, c.Key)
		must(t, err)
		if got.Lifetime != w.read {
			t.Fatalf("write %d of %v: Lifetime = %v, want %v", i, w.write, got.Lifetime, w.read)
		}
	}
}

func incompleteConsentsAreInvalid(t *testing.T, s store.Store) {
	for name, change := range map[string]func(*store.Consent){
		"no issuer":   func(c *store.Consent) { c.Key.Issuer = "" },
		"no subject":  func(c *store.Consent) { c.Key.Subject = "" },
		"no client":   func(c *store.Consent) { c.Key.ClientID = "" },
		"no redirect": func(c *store.Consent) { c.Key.Redirect = "" },
		"no resource": func(c *store.Consent) { c.Key.Resource = "" },
		"no scopes":   func(c *store.Consent) { c.Scopes = nil },
		"no lifetime": func(c *store.Consent) { c.ExpiresAt = c.ApprovedAt },
	} {
		c := consent("g1", "tid:alice", "https://app.example/cb")
		change(&c)
		wantErr(t, name, s.RememberConsent(ctx, c), store.ErrInvalid)
	}
	_, err := s.Consent(ctx, consent("g1", "tid:alice", "https://app.example/cb").Key)
	wantErr(t, "the refused consent", err, store.ErrNotFound)
}

func revokeSubjectAndRevokeAllForgetConsentsBeforeTheCutOff(t *testing.T, s store.Store) {
	cut := t0.Add(time.Hour)
	early := consent("g1", "tid:alice", "https://app.example/cb")
	late := consent("g2", "tid:alice", "https://app.example/cb")
	late.ApprovedAt, late.ExpiresAt = cut, cut.Add(30*24*time.Hour) // not before the cut-off
	bob := consent("g1", "tid:bob", "https://app.example/cb")
	for _, c := range []store.Consent{early, late, bob} {
		must(t, s.RememberConsent(ctx, c))
	}
	revokeSubject(t, s, "tid:alice", cut, cut)
	if remembered(t, s, early) || !remembered(t, s, late) || !remembered(t, s, bob) {
		t.Fatal("revoke-user must forget exactly the subject's consents approved before the cut-off")
	}
	must(t, s.RevokeAll(ctx, cut, cut.Add(time.Second)))
	if remembered(t, s, bob) || !remembered(t, s, late) {
		t.Fatal("revoke-all must forget exactly the consents approved before the cut-off")
	}
}

// An Allow in flight when revoke-user or revoke-all ran is not remembered afterwards (#1319), and a
// consent already there stays as it was. As cutOffRefusesLaterCreatedEarlierGrants.
func aRetainedCutOffRefusesEarlierConsents(t *testing.T, s store.Store) {
	cut := t0.Add(time.Hour)
	approved := func(subject string, at time.Time) store.Consent {
		c := consent("g1", subject, "https://app.example/cb")
		c.ApprovedAt, c.ExpiresAt = at, at.Add(30*24*time.Hour)
		return c
	}
	revokeSubject(t, s, "tid:alice", cut.In(otherZone), cut)
	wantErr(t, "RememberConsent covered by a subject's cut-off", s.RememberConsent(ctx, approved("tid:alice", cut.Add(-tick))), store.ErrRevoked)
	if remembered(t, s, approved("tid:alice", cut)) {
		t.Fatal("the refused consent was stored")
	}
	must(t, s.RememberConsent(ctx, approved("tid:bob", cut.Add(-tick))))
	kept := approved("tid:alice", cut) // not before the cut-off
	must(t, s.RememberConsent(ctx, kept))
	wantErr(t, "RememberConsent over a later consent", s.RememberConsent(ctx, approved("tid:alice", cut.Add(-tick))), store.ErrRevoked)
	if got, err := s.Consent(ctx, kept.Key); err != nil || !got.ApprovedAt.Equal(cut) {
		t.Fatalf("the consent after a refused replacement = %+v, %v; want the one approved at %v", got, err, cut)
	}

	must(t, s.RevokeAll(ctx, cut.Add(time.Minute), cut.Add(time.Minute)))
	wantErr(t, "RememberConsent covered by a cut-off for all", s.RememberConsent(ctx, approved("tid:carol", cut)), store.ErrRevoked)
	must(t, s.Collect(ctx, cut.Add(time.Minute+store.CutOffRetention)))
	must(t, s.RememberConsent(ctx, approved("tid:carol", cut))) // only retained cut-offs count
}

func collectRemovesExpiredConsentsAndAnExpiredGrantForgetsNothing(t *testing.T, s store.Store) {
	g := grant("g1", "tid:alice")
	g.ExpiresAt = t0.Add(10 * time.Minute) // an abandoned login's short grant
	mustCreate(t, s, g)
	live := consent("g1", "tid:alice", "https://app.example/cb")
	expiring := consent("g2", "tid:alice", "https://app.example/cb")
	expiring.ExpiresAt = t0.Add(time.Hour)
	must(t, s.RememberConsent(ctx, live))
	must(t, s.RememberConsent(ctx, expiring))
	must(t, s.Collect(ctx, t0.Add(time.Hour)))
	if remembered(t, s, expiring) {
		t.Fatal("an expired consent survived Collect")
	}
	if !remembered(t, s, live) {
		t.Fatal("collecting an expired grant forgot its user's consent")
	}
}

func revokeGrantForgetsItsUsersConsentsForItsClient(t *testing.T, s store.Store) {
	revokingForgetsTheGrantsConsents(t, s, func() { must(t, s.RevokeGrant(ctx, "g1", t0.Add(time.Minute))) })
}

func refreshTokenReuseForgetsItsUsersConsentsForItsClient(t *testing.T, s store.Store) {
	revokingForgetsTheGrantsConsents(t, s, func() {
		t1 := refresh("g1", 1)
		must(t, s.PutRefreshToken(ctx, t1))
		at := t0.Add(time.Minute)
		must(t, s.RotateRefreshToken(ctx, rotation(t1, refresh("g1", 2), at)))
		wantErr(t, "reuse", s.RotateRefreshToken(ctx, rotation(t1, refresh("g1", 3), at.Add(grace))), store.ErrReused)
	})
}

// revokingForgetsTheGrantsConsents checks that revoke, one way of revoking grant g1, forgets
// exactly the consents of its user (at its IdP) for its client, whatever their redirect.
func revokingForgetsTheGrantsConsents(t *testing.T, s store.Store, revoke func()) {
	t.Helper()
	mustCreate(t, s, grant("g1", "tid:alice"))
	mine := consent("g1", "tid:alice", "https://app.example/cb")
	mineElsewhere := consent("g1", "tid:alice", "http://127.0.0.1/cb")
	otherUser := consent("g1", "tid:bob", "https://app.example/cb")
	otherClient := consent("g2", "tid:alice", "https://app.example/cb")
	otherIdP := consent("g1", "tid:alice", "https://app.example/cb")
	otherIdP.Key.Issuer = "https://other-idp.example/v2.0" // the same subject string at another IdP is another user
	for _, c := range []store.Consent{mine, mineElsewhere, otherUser, otherClient, otherIdP} {
		must(t, s.RememberConsent(ctx, c))
	}
	revoke()
	if remembered(t, s, mine) || remembered(t, s, mineElsewhere) {
		t.Fatal("revoking a grant kept its user's consent for its client")
	}
	if !remembered(t, s, otherUser) || !remembered(t, s, otherClient) || !remembered(t, s, otherIdP) {
		t.Fatal("revoking a grant forgot another user's, another client's or another IdP's consent")
	}
}

// A refresh that renewed the IdP tokens of a grant revoked meanwhile (#92) changes nothing: the
// grant stays gone, and so does the consent its revocation forgot.
func setIdPTokensAfterARevocationNeverRestoresTheConsent(t *testing.T, s store.Store) {
	mustCreate(t, s, grant("g1", "tid:alice"))
	c := consent("g1", "tid:alice", "https://app.example/cb")
	must(t, s.RememberConsent(ctx, c))
	must(t, s.RevokeGrant(ctx, "g1", t0.Add(time.Minute)))
	wantErr(t, "SetIdPTokens on the revoked grant", s.SetIdPTokens(ctx, "g1", grant("g1", "tid:alice").IdPTokens, []byte("sealed-new")), store.ErrNotFound)
	if remembered(t, s, c) {
		t.Fatal("keeping the IdP's new tokens brought back a forgotten consent")
	}
	if _, err := s.Grant(ctx, "g1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("revoked grant after SetIdPTokens: %v, want ErrNotFound", err)
	}
}
