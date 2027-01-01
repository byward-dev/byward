//go:build integration

package postgres

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/store/storetest"
	"github.com/byward-dev/byward/internal/testutil/logsink"
	"github.com/byward-dev/byward/internal/testutil/testcert"
)

var (
	ctx = context.Background()
	t0  = time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
)

// TestMain moves the local zone away from UTC before anything runs: pgx decodes timestamptz in
// time.Local, and the store must return UTC whatever the host's zone (CI runs in UTC).
func TestMain(m *testing.M) {
	time.Local = time.FixedZone("UTC+5:45", 5*60*60+45*60)
	os.Exit(m.Run())
}

// The adapter on each supported PostgreSQL version, over TLS with verify-full: the conformance
// suite, then what only PostgreSQL has (ADR-0007 §2, amended for #227).
func TestIntegrationPostgres(t *testing.T) {
	requirePostgres(t)
	cases := []struct {
		name string
		fn   func(*testing.T, *server)
	}{
		{"RevocationRacingCreateGrantAcrossReplicasLeavesNoCoveredGrant", revocationRacingCreateGrantAcrossReplicasLeavesNoCoveredGrant},
		{"RevocationRacingRememberConsentAcrossReplicasLeavesNoCoveredConsent", revocationRacingRememberConsentAcrossReplicasLeavesNoCoveredConsent},
		{"CreateGrantsRacingAtTheCapAcrossReplicasNeverExceedIt", createGrantsRacingAtTheCapAcrossReplicasNeverExceedIt},
		{"RedemptionsRacingAtTheCapAcrossReplicasNeverExceedIt", redemptionsRacingAtTheCapAcrossReplicasNeverExceedIt},
		{"AClientMarkedUsedWhileARegistrationWaitsToDropItStays", aClientMarkedUsedWhileARegistrationWaitsToDropItStays},
		{"ARetriedRegistrationReportsOnlyWhatItsLastAttemptEvicted", aRetriedRegistrationReportsOnlyWhatItsLastAttemptEvicted},
		{"ARegistrationThatFailsAtTheCapEvictsAndReportsNothing", aRegistrationThatFailsAtTheCapEvictsAndReportsNothing},
		{"SizeOfEachRow", sizeOfEachRow},
		{"AConcurrentInsertOfTheSameIDIsErrExists", aConcurrentInsertOfTheSameIDIsErrExists},
		{"MigrationsRunOneAtATime", migrationsRunOneAtATime},
		{"NewerSchemaIsRefused", newerSchemaIsRefused},
		{"AnOperatorOpenFindsTheSchemaOrCreatesNothing", anOperatorOpenFindsTheSchemaOrCreatesNothing},
		{"FixturesMigrateToTheCurrentSchemaKeepingTheirData", fixturesMigrateToTheCurrentSchemaKeepingTheirData},
		{"FailedMigrationChangesNothing", failedMigrationChangesNothing},
		{"AnEpochBumpCountsAtOnceWithoutAReopen", anEpochBumpCountsAtOnceWithoutAReopen},
		{"OnlyCommittedWritesAdvanceTheWriteSequence", onlyCommittedWritesAdvanceTheWriteSequence},
		{"CollectDropsExpiredSpentRecords", collectDropsExpiredSpentRecords},
		{"EveryTableIsCollectedOrBounded", everyTableIsCollectedOrBounded},
		{"CollectSkipsWhileAnotherReplicaCollects", collectSkipsWhileAnotherReplicaCollects},
		{"ACollectionCutShortKeepsWhatItDeleted", aCollectionCutShortKeepsWhatItDeleted},
		{"ARestartedReplicasCollectionMarksItForARestore", aRestartedReplicasCollectionMarksItForARestore},
		{"ACollectionSkipsARowAWriteHolds", aCollectionSkipsARowAWriteHolds},
		{"VerifyFullRefusesAnotherCAOrHostName", verifyFullRefusesAnotherCAOrHostName},
		{"PingAnswersWhileOpenAndFailsAfterClose", pingAnswersWhileOpenAndFailsAfterClose},
		{"EmptyIdPTokensReadBackAsNone", emptyIdPTokensReadBackAsNone},
		{"AnOlderBinarysReapprovalDropsWhatItDoesNotRecord", anOlderBinarysReapprovalDropsWhatItDoesNotRecord},
		{"ARestoreStartsOneEpochAcrossReplicas", aRestoreStartsOneEpochAcrossReplicas},
		{"ARestoreTheSequenceCannotShowIsFound", aRestoreTheSequenceCannotShowIsFound},
		{"ASecondRestoreFromANewerCopyIsFoundToo", aSecondRestoreFromANewerCopyIsFoundToo},
		{"ARestoreStartsOneEpochWhenTheHeartbeatAfterItFails", aRestoreStartsOneEpochWhenTheHeartbeatAfterItFails},
		{"ANewReplicasSingleHeartbeatIsNoProofOfARestore", aNewReplicasSingleHeartbeatIsNoProofOfARestore},
		{"ARestoreBetweenALookAndItsHeartbeatIsFound", aRestoreBetweenALookAndItsHeartbeatIsFound},
		{"OnlyTheHeartbeatShowsWhatAFailoverLost", onlyTheHeartbeatShowsWhatAFailoverLost},
		{"OnlyAReplicasLooksStoreItsHeartbeat", onlyAReplicasLooksStoreItsHeartbeat},
		{"CollectDropsOnlyOldHeartbeats", collectDropsOnlyOldHeartbeats},
		{"AReplicasFirstCheckFindsARestore", aReplicasFirstCheckFindsARestore},
		{"ARestoreWhoseNewEpochFailsIsFoundAgain", aRestoreWhoseNewEpochFailsIsFoundAgain},
		{"ARestoreAfterAnAdoptedEpochStartsTheNext", aRestoreAfterAnAdoptedEpochStartsTheNext},
		{"AFailedHeartbeatIsReportedAndNotTakenAsStored", aFailedHeartbeatIsReportedAndNotTakenAsStored},
		{"AHeartbeatThatLandsLateIsNoRestore", aHeartbeatThatLandsLateIsNoRestore},
		{"AReplicaSuspendedForDaysWarnsThatItCannotTell", aReplicaSuspendedForDaysWarnsThatItCannotTell},
		{"HeartbeatsRunAtReadCommittedWhateverTheDefault", heartbeatsRunAtReadCommittedWhateverTheDefault},
		{"AValueLostInACrashIsNoRestore", aValueLostInACrashIsNoRestore},
		{"ConcurrentWritesAreNoRestore", concurrentWritesAreNoRestore},
		{"NewEpochStartsAnEpochEachTimeThatRunningReplicasAdopt", newEpochStartsAnEpochEachTimeThatRunningReplicasAdopt},
		{"DescribeNamesTheDatabaseAndItsTLSNeverThePassword", describeNamesTheDatabaseAndItsTLSNeverThePassword},
		{"AReuseWhoseRevocationFailsReportsTheFailureAndKeepsTheGrant", aReuseWhoseRevocationFailsReportsTheFailureAndKeepsTheGrant},
		{"TheSharedBucketAnswersTheSharedCases", theSharedBucketAnswersTheSharedCases},
		{"ConcurrentTakesOnTwoReplicasLoseNoCount", concurrentTakesOnTwoReplicasLoseNoCount},
		{"TheSweepDropsOnlyFullBuckets", theSweepDropsOnlyFullBuckets},
		{"TakesRunAtReadCommittedWhateverTheDefault", takesRunAtReadCommittedWhateverTheDefault},
		{"TheTableIsUnloggedAndKeepsNoAddress", theTableIsUnloggedAndKeepsNoAddress},
		{"ATakesDeadlineCoversThePoolAndTheQuery", aTakesDeadlineCoversThePoolAndTheQuery},
		{"TheSweepDeletesInBatchesAndSkipsWhileAnotherSweeps", theSweepDeletesInBatchesAndSkipsWhileAnotherSweeps},
		{"EachEndpointHasItsOwnBucket", eachEndpointHasItsOwnBucket},
		{"TheSweepTakesNoStoreWrite", theSweepTakesNoStoreWrite},
		{"AnEventCommittedOutOfOrderIsStillRead", anEventCommittedOutOfOrderIsStillRead},
		{"ACursorReadsEveryEventARestoreHoldsThenTheNewOnes", aCursorReadsEveryEventARestoreHoldsThenTheNewOnes},
		{"TheRelayIsUnloggedAndTakesNoStoreWrite", theRelayIsUnloggedAndTakesNoStoreWrite},
		{"ARelayNotificationNamesItsAddresseeAloneAndARefusedPutNone", aRelayNotificationNamesItsAddresseeAloneAndARefusedPutNone},
		{"AnAnswerAndItsOutcomeCrossTwoReplicas", anAnswerAndItsOutcomeCrossTwoReplicas},
		{"ALostListenerMissesNoAnswerAndWakesEveryoneOnceItListensAgain", aLostListenerMissesNoAnswerAndWakesEveryoneOnceItListensAgain},
		{"TheRelaysBoundsHoldInTheDatabase", theRelaysBoundsHoldInTheDatabase},
		{"CloseEndsTheListeningConnection", closeEndsTheListeningConnection},
		{"OnlyBehindATransactionPoolerAReplicaWarnsThatNoNotificationArrives", onlyBehindATransactionPoolerAReplicaWarnsThatNoNotificationArrives},
		{"ABoundedCallToAStalledServerEndsAtItsBound", aBoundedCallToAStalledServerEndsAtItsBound},
		{"APoolOfSilentConnectionsDoesNotKeepTheDenyListStale", aPoolOfSilentConnectionsDoesNotKeepTheDenyListStale},
	}
	// A swept table's case must run, or the walk would pass on a sweep nothing tests.
	ours := map[string]bool{}
	for _, c := range cases {
		ours[c.name] = true
	}
	for table, name := range sweptBy {
		if !ours[name] {
			t.Fatalf("sweptBy[%q] = %q, which is no case of this test", table, name)
		}
	}
	for _, img := range postgresImages {
		t.Run(img.Name, func(t *testing.T) {
			srv := startPostgres(t, img.Image)
			t.Run("Conformance", func(t *testing.T) {
				storetest.Run(t, func(t *testing.T) store.Store {
					s, _ := srv.open(t)
					return s
				})
			})
			t.Run("RelayConformance", func(t *testing.T) {
				storetest.RunRelay(t, func(t *testing.T) storetest.RelayStore {
					s, _ := srv.open(t)
					return s
				})
			})
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) { tc.fn(t, srv) })
			}
		})
	}
}

func grant(id, subject string) store.Grant {
	return store.Grant{ID: id, ClientID: "c", Subject: subject, Issuer: "https://idp.example/v2.0",
		Resource: "https://mcp.example.com/mcp", Scopes: []string{"mcp"}, CreatedAt: t0, ExpiresAt: t0.Add(24 * time.Hour)}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// Write skew, made to happen: replica A's CreateGrant has checked for a cut-off and waits to insert
// (an uncommitted grant with the same ID holds it) while replica B's cut-off commits. Under READ
// COMMITTED, A would then insert a grant the cut-off covers. SERIALIZABLE aborts A with 40001, and
// A's retry sees the cut-off and refuses (store.Grants.CreateGrant).
func revocationRacingCreateGrantAcrossReplicasLeavesNoCoveredGrant(t *testing.T, srv *server) {
	cutOff := t0.Add(time.Hour)
	for _, tc := range []struct {
		name   string
		revoke func(*Store) error
	}{
		{"RevokeSubject", func(s *Store) error { _, err := s.RevokeSubject(ctx, "tid:alice", cutOff, cutOff); return err }},
		{"RevokeAll", func(s *Store) error { return s.RevokeAll(ctx, cutOff, cutOff) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, db := srv.open(t)
			b := srv.openOn(t, db)
			holder, watch := srv.conn(t, db), srv.conn(t, db)
			tx, err := holder.Begin(ctx)
			must(t, err)
			defer func() { _ = tx.Rollback(ctx) }()
			_, err = tx.Exec(ctx, `INSERT INTO grants (id, client_id, subject, issuer, resource, scopes, created_at, expires_at, epoch)
				VALUES ('g', 'c', 'tid:other', '', '', '{}', $1, $2, 1)`, t0, t0.Add(time.Hour))
			must(t, err)

			done := make(chan error, 1)
			go func() {
				_, _, err := a.CreateGrant(ctx, grant("g", "tid:alice"), 0)
				done <- err
			}()
			waitFor(t, watch, "A's insert to wait", `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
				WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE 'INSERT INTO grants%')`)
			must(t, tc.revoke(b))
			must(t, tx.Rollback(ctx))

			if err := <-done; !errors.Is(err, store.ErrRevoked) {
				t.Fatalf("CreateGrant = %v, want ErrRevoked after its retry", err)
			}
			if _, err := b.Grant(ctx, "g"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("a grant the cut-off covers was stored: %v", err)
			}
		})
	}
}

// The same write skew for a remembered consent (#1319): A's RememberConsent has checked for a cut-off
// and waits to insert while B's cut-off commits. A's retry sees the cut-off and refuses.
func revocationRacingRememberConsentAcrossReplicasLeavesNoCoveredConsent(t *testing.T, srv *server) {
	a, db := srv.open(t)
	b := srv.openOn(t, db)
	holder, watch := srv.conn(t, db), srv.conn(t, db)
	tx, err := holder.Begin(ctx)
	must(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	k := aConsent.Key
	_, err = tx.Exec(ctx, `INSERT INTO consents (issuer, subject, client_id, redirect, resource, scopes, approved_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, '{}', $6, $7)`, k.Issuer, k.Subject, k.ClientID, k.Redirect, k.Resource, t0, t0.Add(time.Hour))
	must(t, err)

	done := make(chan error, 1)
	go func() { done <- a.RememberConsent(ctx, aConsent) }()
	waitFor(t, watch, "A's insert to wait", `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
		WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE 'INSERT INTO consents%')`)
	cutOff := t0.Add(time.Hour)
	_, err = b.RevokeSubject(ctx, k.Subject, cutOff, cutOff)
	must(t, err)
	must(t, tx.Rollback(ctx))

	if err := <-done; !errors.Is(err, store.ErrRevoked) {
		t.Fatalf("RememberConsent = %v, want ErrRevoked after its retry", err)
	}
	if _, err := b.Consent(ctx, k); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a consent the cut-off covers was stored: %v", err)
	}
}

// Write skew at the grant cap, made to happen: replica A's CreateGrant has counted alice's live
// grants, one below the cap, and waits to insert (an uncommitted grant with the same ID holds it)
// while replica B stores alice's grant that reaches the cap. Under READ COMMITTED, A would then insert
// one past the cap. SERIALIZABLE aborts A with 40001, and A's retry counts B's grant and evicts
// alice's oldest (store.Grants.CreateGrant).
func createGrantsRacingAtTheCapAcrossReplicasNeverExceedIt(t *testing.T, srv *server) {
	const limit = 3
	at := func(id string, n int) store.Grant {
		g := grant(id, "tid:alice")
		g.CreatedAt = t0.Add(time.Duration(n) * time.Second)
		g.IdPTokens = []byte("sealed") // a sign-in's grant: the cap counts only these
		return g
	}
	a, db := srv.open(t)
	b := srv.openOn(t, db)
	for i, id := range []string{"old-0", "old-1"} {
		_, _, err := a.CreateGrant(ctx, at(id, i), limit)
		must(t, err)
	}
	holder, watch := srv.conn(t, db), srv.conn(t, db)
	tx, err := holder.Begin(ctx)
	must(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, `INSERT INTO grants (id, client_id, subject, issuer, resource, scopes, created_at, expires_at, epoch)
		VALUES ('g', 'c', 'tid:other', '', '', '{}', $1, $2, 1)`, t0, t0.Add(time.Hour))
	must(t, err)

	type result struct {
		evicted []string
		err     error
	}
	done := make(chan result, 1)
	go func() {
		_, evicted, err := a.CreateGrant(ctx, at("g", 10), limit)
		done <- result{evicted, err}
	}()
	waitFor(t, watch, "A's insert to wait", `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
		WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE 'INSERT INTO grants%')`)
	if _, evicted, err := b.CreateGrant(ctx, at("b", 5), limit); err != nil || evicted != nil {
		t.Fatalf("B's grant, the third: evicted %v, err %v; want neither", evicted, err)
	}
	must(t, tx.Rollback(ctx))

	r := <-done
	must(t, r.err)
	if !slices.Equal(r.evicted, []string{"old-0"}) {
		t.Fatalf("A evicted %v, want [old-0]: its retry counts B's grant", r.evicted)
	}
	live := 0
	for _, id := range []string{"old-0", "old-1", "b", "g"} {
		if _, err := b.Grant(ctx, id); err == nil {
			live++
		}
	}
	if live != limit {
		t.Fatalf("%d of alice's grants live, want %d", live, limit)
	}
}

// A client's first use racing with the registration that would drop it, made to happen: the
// registration has chosen the client and waits to delete it (its use, not yet committed, holds the
// row). SERIALIZABLE aborts the deletion once the use commits, and the retry finds every client used
// (store.Clients.CreateClient).
func aClientMarkedUsedWhileARegistrationWaitsToDropItStays(t *testing.T, srv *server) {
	s, db := srv.open(t)
	c := func(id string) store.Client {
		return store.Client{ID: id, Metadata: []byte("{}"), CreatedAt: t0, ExpiresAt: t0.Add(time.Hour)}
	}
	_, err := s.CreateClient(ctx, c("old"), 1)
	must(t, err)
	user, watch := srv.conn(t, db), srv.conn(t, db)
	tx, err := user.Begin(ctx)
	must(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, "UPDATE clients SET used_at = $1 WHERE id = 'old'", t0)
	must(t, err)

	done := make(chan error, 1)
	go func() {
		_, err := s.CreateClient(ctx, c("new"), 1)
		done <- err
	}()
	waitFor(t, watch, "the deletion to wait", `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
		WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE 'DELETE FROM clients%')`)
	must(t, tx.Commit(ctx))

	if err := <-done; !errors.Is(err, store.ErrFull) {
		t.Fatalf("the registration: %v, want ErrFull", err)
	}
	if got, err := s.Client(ctx, "old"); err != nil || got.UsedAt.IsZero() {
		t.Fatalf("the used client: %+v, %v; want it stored and used", got, err)
	}
}

// A registration's first attempt evicts old and waits to insert (an uncommitted client with the same ID
// holds it), while another transaction deletes the other client it counted. SERIALIZABLE aborts the
// attempt; the retry finds room, so old stays and is not reported evicted (store.Clients.CreateClient, #1343).
func aRetriedRegistrationReportsOnlyWhatItsLastAttemptEvicted(t *testing.T, srv *server) {
	s, db := srv.open(t)
	c := func(id string, n int) store.Client {
		at := t0.Add(time.Duration(n) * time.Second)
		return store.Client{ID: id, Metadata: []byte("{}"), CreatedAt: at, ExpiresAt: at.Add(time.Hour)}
	}
	for i, id := range []string{"old", "other"} {
		_, err := s.CreateClient(ctx, c(id, i), 2)
		must(t, err)
	}
	holder, deleter, watch := srv.conn(t, db), srv.conn(t, db), srv.conn(t, db)
	hold, err := holder.Begin(ctx)
	must(t, err)
	defer func() { _ = hold.Rollback(ctx) }()
	_, err = hold.Exec(ctx, "INSERT INTO clients (id, metadata, created_at, expires_at) VALUES ('new', '{}', $1, $2)", t0, t0.Add(time.Hour))
	must(t, err)

	type result struct {
		evicted []string
		err     error
	}
	done := make(chan result, 1)
	go func() {
		evicted, err := s.CreateClient(ctx, c("new", 2), 2)
		done <- result{evicted, err}
	}()
	waitFor(t, watch, "the insert to wait", `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
		WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE 'INSERT INTO clients%')`)
	tx, err := deleter.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	must(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	var n int
	must(t, tx.QueryRow(ctx, "SELECT count(*) FROM clients").Scan(&n)) // reads old, which the attempt deletes: the other half of the skew
	_, err = tx.Exec(ctx, "DELETE FROM clients WHERE id = 'other'")
	must(t, err)
	must(t, tx.Commit(ctx))
	must(t, hold.Rollback(ctx))

	r := <-done
	must(t, r.err)
	if r.evicted != nil {
		t.Errorf("evicted %v, want none: the attempt that evicted it was rolled back", r.evicted)
	}
	if _, err := s.Client(ctx, "old"); err != nil {
		t.Errorf("old: %v, want it stored", err)
	}
}

// A registration at the cap whose insert fails after the deletion reports that failure and no client as
// evicted, and the old client stays, as TestARegistrationThatFailsAtTheCapEvictsAndReportsNothing in
// internal/store/sqlite (#1343).
func aRegistrationThatFailsAtTheCapEvictsAndReportsNothing(t *testing.T, srv *server) {
	s, db := srv.open(t)
	c := func(id string) store.Client {
		return store.Client{ID: id, Metadata: []byte("{}"), CreatedAt: t0, ExpiresAt: t0.Add(time.Hour)}
	}
	_, err := s.CreateClient(ctx, c("old"), 1)
	must(t, err)
	refuseOn(t, srv, db, "INSERT", "clients")
	evicted, err := s.CreateClient(ctx, c("new"), 1)
	if evicted != nil || err == nil || errors.Is(err, store.ErrFull) || !strings.Contains(err.Error(), "refused by the test") {
		t.Fatalf("evicted %v, err %v; want none and the trigger's refusal", evicted, err)
	}
	if _, err := s.Client(ctx, "old"); err != nil {
		t.Fatalf("old: %v, want it kept", err)
	}
}

// The same write skew at the cap on redeemed grants (#1179): replica A's RedeemGrant of g has
// counted alice's redeemed grants, one below the cap, and waits to mark g (a row lock another
// transaction holds on g keeps it) while replica B redeems the grant that reaches the cap. A's retry
// counts B's and evicts alice's oldest redeemed grant (store.Grants.RedeemGrant).
func redemptionsRacingAtTheCapAcrossReplicasNeverExceedIt(t *testing.T, srv *server) {
	const limit = 3
	// at is createGrantsRacingAtTheCapAcrossReplicasNeverExceedIt's: change both.
	at := func(id string, n int) store.Grant {
		g := grant(id, "tid:alice")
		g.CreatedAt = t0.Add(time.Duration(n) * time.Second)
		g.IdPTokens = []byte("sealed") // a sign-in's grant: the cap counts only these
		return g
	}
	a, db := srv.open(t)
	b := srv.openOn(t, db)
	for i, id := range []string{"old-0", "old-1", "b", "g"} {
		_, _, err := a.CreateGrant(ctx, at(id, i), 0)
		must(t, err)
	}
	for _, id := range []string{"old-0", "old-1"} {
		_, err := a.RedeemGrant(ctx, id, t0, t0.Add(time.Hour), limit)
		must(t, err)
	}
	holder, watch := srv.conn(t, db), srv.conn(t, db)
	tx, err := holder.Begin(ctx)
	must(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, "SELECT 1 FROM grants WHERE id = 'g' FOR UPDATE")
	must(t, err)

	type result struct {
		evicted []string
		err     error
	}
	done := make(chan result, 1)
	go func() {
		evicted, err := a.RedeemGrant(ctx, "g", t0, t0.Add(time.Hour), limit)
		done <- result{evicted, err}
	}()
	waitFor(t, watch, "A's update to wait", `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
		WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE 'UPDATE grants%')`)
	if evicted, err := b.RedeemGrant(ctx, "b", t0, t0.Add(time.Hour), limit); err != nil || evicted != nil {
		t.Fatalf("B's redemption, the third: evicted %v, err %v; want neither", evicted, err)
	}
	must(t, tx.Rollback(ctx))

	r := <-done
	must(t, r.err)
	if !slices.Equal(r.evicted, []string{"old-0"}) {
		t.Fatalf("A evicted %v, want [old-0]: its retry counts B's redemption", r.evicted)
	}
	live := 0
	for _, id := range []string{"old-0", "old-1", "b", "g"} {
		if g, err := b.Grant(ctx, id); err == nil && g.Redeemed {
			live++
		}
	}
	if live != limit {
		t.Fatalf("%d of alice's grants redeemed and live, want %d", live, limit)
	}
}

// A key inserted by a writer that is not SERIALIZABLE (an operator's SQL, say) while CreateGrant
// waits to insert the same one is a unique violation, not a serialization failure: SSI converts
// only conflicts with SERIALIZABLE transactions (postgresql.org/docs/current/transaction-iso.html).
// The retry's own check then reports ErrExists, as the contract says.
func aConcurrentInsertOfTheSameIDIsErrExists(t *testing.T, srv *server) {
	s, db := srv.open(t)
	holder, watch := srv.conn(t, db), srv.conn(t, db)
	tx, err := holder.Begin(ctx)
	must(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, `INSERT INTO grants (id, client_id, subject, issuer, resource, scopes, created_at, expires_at, epoch)
		VALUES ('g', 'c', 'tid:other', '', '', '{}', $1, $2, 1)`, t0, t0.Add(time.Hour))
	must(t, err)

	done := make(chan error, 1)
	go func() {
		_, _, err := s.CreateGrant(ctx, grant("g", "tid:alice"), 0)
		done <- err
	}()
	waitFor(t, watch, "the insert to wait", `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
		WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE 'INSERT INTO grants%')`)
	must(t, tx.Commit(ctx))
	if err := <-done; !errors.Is(err, store.ErrExists) {
		t.Fatalf("CreateGrant = %v, want ErrExists after its retry", err)
	}
}

// Replicas that start together migrate one at a time: while another holds the migration lock, Open
// waits and changes nothing, then finds the schema migrated.
func migrationsRunOneAtATime(t *testing.T, srv *server) {
	db := srv.newDatabase(t)
	holder := srv.conn(t, db)
	_, err := holder.Exec(ctx, "SELECT pg_advisory_lock($1)", migrateLock)
	must(t, err)
	done := make(chan error, 1)
	openCtx := bounded(t)
	go func() {
		s, err := Open(openCtx, Options{DSN: srv.dsn(db)})
		if err == nil {
			_ = s.Close()
		}
		done <- err
	}()
	waitFor(t, holder, "Open to wait for the migration lock", `SELECT EXISTS (SELECT 1 FROM pg_locks
		WHERE locktype = 'advisory' AND NOT granted AND database = (SELECT oid FROM pg_database WHERE datname = current_database()))`)
	var migrated bool
	must(t, holder.QueryRow(ctx, "SELECT to_regclass('grants') IS NOT NULL").Scan(&migrated))
	if migrated {
		t.Fatal("Open migrated while another migrator held the lock")
	}
	_, err = holder.Exec(ctx, "SELECT pg_advisory_unlock($1)", migrateLock)
	must(t, err)
	must(t, <-done)
	if v := version(t, holder); v != schemaVersion() {
		t.Fatalf("schema v%d, want v%d", v, schemaVersion())
	}
}

func newerSchemaIsRefused(t *testing.T, srv *server) {
	s, db := srv.open(t)
	must(t, s.Close())
	_, err := srv.conn(t, db).Exec(ctx, "UPDATE schema_version SET version = $1", schemaVersion()+1)
	must(t, err)
	_, err = Open(bounded(t), Options{DSN: srv.dsn(db)})
	if err == nil || !strings.Contains(err.Error(), "newer than this binary") {
		t.Fatalf("err = %v, want the downgrade refusal", err)
	}
}

// L152: an operator command's open (MustExist) finds byward's schema at this binary's version, or
// fails having created and migrated nothing: a database without the schema, or one that does not
// exist, is store.ErrNoStore naming the database (never the DSN); another version is refused and
// stays as it was.
func anOperatorOpenFindsTheSchemaOrCreatesNothing(t *testing.T, srv *server) {
	// tables lists the database's tables, and schema_version's value when it has one.
	tables := func(t *testing.T, db string) string {
		c := srv.conn(t, db)
		rows, err := c.Query(ctx, "SELECT tablename FROM pg_tables WHERE schemaname = current_schema() ORDER BY tablename")
		must(t, err)
		names, err := pgx.CollectRows(rows, pgx.RowTo[string])
		must(t, err)
		out := strings.Join(names, ",")
		if slices.Contains(names, "schema_version") {
			var v int
			must(t, c.QueryRow(ctx, "SELECT version FROM schema_version").Scan(&v))
			out += fmt.Sprintf(" at v%d", v)
		}
		return out
	}
	storeAt := func(v int) func(*testing.T, string) {
		return func(t *testing.T, db string) {
			must(t, srv.openOn(t, db).Close())
			_, err := srv.conn(t, db).Exec(ctx, "UPDATE schema_version SET version = $1", v)
			must(t, err)
		}
	}
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, db string)
		is      error  // the sentinel the refusal wraps; nil when Open succeeds
		want    string // in the error; "" when Open succeeds
	}{
		{"an empty database", func(*testing.T, string) {}, store.ErrNoStore, "holds no byward schema"},
		{"another program's tables", func(t *testing.T, db string) {
			_, err := srv.conn(t, db).Exec(ctx, "CREATE TABLE notes (body text)")
			must(t, err)
		}, store.ErrNoStore, "holds no byward schema"},
		{"schema_version at 0", func(t *testing.T, db string) {
			_, err := srv.conn(t, db).Exec(ctx, "CREATE TABLE schema_version (version integer NOT NULL); INSERT INTO schema_version VALUES (0)")
			must(t, err)
		}, store.ErrNoStore, "holds no byward schema"},
		{"an older schema", storeAt(schemaVersion() - 1), store.ErrOlderSchema, fmt.Sprintf("v%d, this byward's v%d", schemaVersion()-1, schemaVersion())},
		{"a newer schema", storeAt(schemaVersion() + 1), store.ErrNewerSchema, fmt.Sprintf("v%d, this byward's v%d", schemaVersion()+1, schemaVersion())},
		{"the store", storeAt(schemaVersion()), nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := srv.newDatabase(t)
			tc.prepare(t, db)
			before := tables(t, db)
			st, err := Open(bounded(t), Options{DSN: srv.dsn(db), MustExist: true})
			if tc.want == "" {
				if err != nil {
					t.Fatalf("Open(MustExist) on the store: %v", err)
				}
				must(t, st.Close())
				return
			}
			if err == nil {
				must(t, st.Close())
				t.Fatal("Open(MustExist) succeeded")
			}
			for _, sentinel := range []error{store.ErrNoStore, store.ErrOlderSchema, store.ErrNewerSchema} {
				if errors.Is(err, sentinel) != (sentinel == tc.is) {
					t.Fatalf("Open(MustExist) = %v; errors.Is(%v) = %v, want %v", err, sentinel, errors.Is(err, sentinel), sentinel == tc.is)
				}
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Open(MustExist) = %v; want it to say %q", err, tc.want)
			}
			if tc.is == store.ErrNoStore && (!strings.Contains(err.Error(), "host="+srv.Host+" port="+srv.Port+" dbname="+db) || strings.Contains(err.Error(), srv.Password)) {
				t.Fatalf("Open(MustExist) = %v; want it to name the database, never the password", err)
			}
			if after := tables(t, db); after != before {
				t.Fatalf("the refused open changed the database: %q, then %q", before, after)
			}
		})
	}
	t.Run("a database that does not exist", func(t *testing.T) {
		_, err := Open(bounded(t), Options{DSN: srv.dsn("no_such_database"), MustExist: true})
		if !errors.Is(err, store.ErrNoStore) || !strings.Contains(err.Error(), "host="+srv.Host+" port="+srv.Port+" dbname=no_such_database") ||
			!strings.Contains(err.Error(), "does not exist") || strings.Contains(err.Error(), srv.Password) {
			t.Fatalf("Open(MustExist) = %v; want store.ErrNoStore naming the missing database, never the password", err)
		}
	})
	// A connection the server refuses is not a missing store: exit 1 with the real error, not 2.
	t.Run("a wrong password", func(t *testing.T) {
		u, err := url.Parse(srv.dsn(srv.newDatabase(t)))
		must(t, err)
		u.User = url.UserPassword(u.User.Username(), "not-the-password")
		_, err = Open(bounded(t), Options{DSN: u.String(), MustExist: true})
		if err == nil || errors.Is(err, store.ErrNoStore) || errors.Is(err, store.ErrOlderSchema) || errors.Is(err, store.ErrNewerSchema) ||
			!strings.Contains(err.Error(), "connect or read schema version") || !strings.Contains(err.Error(), "28P01") ||
			strings.Contains(err.Error(), "not-the-password") {
			t.Fatalf("Open(MustExist) with a wrong password = %v; want the server's refusal (28P01) as a connection error, no sentinel, without the password", err)
		}
	})
}

// The schema version that first holds each part of the migration fixture.
var fixtureSince = storetest.FixtureSince{RevokeAll: 1, RotatedToken: 1, Client: 1, Consent: 1, SpentLogin: 1, SpentAssertion: 2, MarkedConsents: 3, ShownLifetimes: 4, ConsentAnswer: 5, Event: 7, PendingGrant: 9}

// Migration fixtures (ADR-0024 §11): each released schema version, with data, migrated to the
// current schema and read back through the store, in UTC.
func fixturesMigrateToTheCurrentSchemaKeepingTheirData(t *testing.T, srv *server) {
	_, fresh := srv.open(t)
	want := schemaOf(t, srv.conn(t, fresh))
	for v := 1; v <= schemaVersion(); v++ {
		t.Run(fmt.Sprintf("v%d", v), func(t *testing.T) {
			db := srv.newDatabase(t)
			loadFixture(t, srv.conn(t, db), v)
			s := srv.openOn(t, db)

			if got := schemaOf(t, srv.conn(t, db)); !reflect.DeepEqual(got, want) {
				t.Fatalf("migrated schema differs from a fresh one:\n got %q\nwant %q", got, want)
			}
			storetest.CheckFixture(t, s, v, fixtureSince)
		})
	}
}

// A migration that fails leaves the database exactly as it was: its DDL and the version bump are
// one transaction, and the binary before it still opens the database.
func failedMigrationChangesNothing(t *testing.T, srv *server) {
	db := srv.newDatabase(t)
	c := srv.conn(t, db)
	loadFixture(t, c, schemaVersion())
	before := schemaOf(t, c)

	saved := migrations
	migrations = append(append([]string{}, saved...), "CREATE TABLE half_done (a integer); UPDATE grants SET subject = 'x'; SELECT * FROM no_such_table;")
	t.Cleanup(func() { migrations = saved })

	s, err := Open(bounded(t), Options{DSN: srv.dsn(db)})
	if err == nil {
		_ = s.Close()
		t.Fatal("Open succeeded although a migration fails")
	}
	if want := fmt.Sprintf("migrate to v%d", len(saved)+1); !strings.Contains(err.Error(), want) {
		t.Fatalf("Open failed before the injected migration ran: %v (want %q)", err, want)
	}
	if v := version(t, c); v != len(saved) {
		t.Fatalf("schema v%d after a failed migration, want v%d", v, len(saved))
	}
	if after := schemaOf(t, c); !reflect.DeepEqual(after, before) {
		t.Fatalf("schema changed by a failed migration:\n%q\n%q", before, after)
	}
	migrations = saved
	if g, err := srv.openOn(t, db).Grant(ctx, storetest.FixtureGrant.ID); err != nil || !reflect.DeepEqual(g, storetest.FixtureGrant) {
		t.Fatalf("data after a failed migration = %+v, %v; want %+v", g, err, storetest.FixtureGrant)
	}
}

// The epoch is read in SQL on every use (ADR-0007 §9): a bump by anyone counts at once, without a
// reopen, for refresh tokens of older grants and for new grants.
func anEpochBumpCountsAtOnceWithoutAReopen(t *testing.T, srv *server) {
	s, db := srv.open(t)
	if g, _, err := s.CreateGrant(ctx, grant("old", "tid:a"), 0); err != nil || g.Epoch != 1 {
		t.Fatalf("CreateGrant = %+v, %v; want epoch 1", g, err)
	}
	old := store.RefreshToken{Hash: sha256.Sum256([]byte("old")), GrantID: "old", ClientID: "c", CreatedAt: t0, IdleExpiresAt: t0.Add(time.Hour)}
	must(t, s.PutRefreshToken(ctx, old))

	_, err := srv.conn(t, db).Exec(ctx, "UPDATE meta SET value = value + 1 WHERE key = 'epoch'")
	must(t, err)

	if _, err := s.RefreshToken(ctx, old.Hash, t0); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a refresh token from the older epoch: %v, want ErrNotFound", err)
	}
	next := store.RefreshToken{Hash: sha256.Sum256([]byte("next")), GrantID: "old", ClientID: "c", CreatedAt: t0, IdleExpiresAt: t0.Add(time.Hour)}
	if err := s.RotateRefreshToken(ctx, store.RotateRequest{Old: old.Hash, Next: next, Now: t0}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("rotating a refresh token from the older epoch: %v, want ErrNotFound", err)
	}
	if g, _, err := s.CreateGrant(ctx, grant("new", "tid:a"), 0); err != nil || g.Epoch != 2 {
		t.Fatalf("CreateGrant after the bump = %+v, %v; want epoch 2", g, err)
	}
	if g, err := s.Grant(ctx, "new"); err != nil || g.Epoch != 2 {
		t.Fatalf("stored grant = %+v, %v; want epoch 2", g, err)
	}
}

// storeWrites is the store_writes sequence's value as c reads it, 0 before its first value: a new
// sequence's first nextval leaves last_value as it is and sets is_called (restore.go).
func storeWrites(t *testing.T, c *pgx.Conn) (n int64) {
	t.Helper()
	must(t, c.QueryRow(ctx, "SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM store_writes").Scan(&n))
	return n
}

// Restore detection reads the store_writes sequence (ADR-0007 §9): every committed write takes a
// value from it, and so does a collection, once however many passes it runs (#1180); a refused
// write commits nothing and takes none.
func onlyCommittedWritesAdvanceTheWriteSequence(t *testing.T, srv *server) {
	s, db := srv.open(t)
	c := srv.conn(t, db)
	writes := func() int64 { return storeWrites(t, c) }
	start := writes()
	_, _, err := s.CreateGrant(ctx, grant("g", "tid:a"), 0)
	must(t, err)
	must(t, s.Collect(ctx, t0))
	if got := writes(); got != start+2 {
		t.Fatalf("store_writes = %d after a grant and a collection, want %d", got, start+2)
	}
	if _, _, err := s.CreateGrant(ctx, grant("g", "tid:a"), 0); !errors.Is(err, store.ErrExists) {
		t.Fatalf("second CreateGrant: %v, want ErrExists", err)
	}
	if got := writes(); got != start+2 {
		t.Fatalf("store_writes = %d after a refused write, want %d", got, start+2)
	}
	spend(t, s, "w", 5)
	before := writes()
	passes, err := s.collect(ctx, t0.Add(time.Hour), 2)
	must(t, err)
	if got := writes(); passes != 16 || got != before {
		t.Fatalf("a collection's %d passes took %d store_writes values, want 16 passes and none", passes, got-before)
	}
}

func collectDropsExpiredSpentRecords(t *testing.T, srv *server) {
	storetest.CollectDropsExpiredSpent(t, func(t *testing.T) (store.Store, func(storetest.Spent) int) {
		s, db := srv.open(t)
		c := srv.conn(t, db)
		return s, func(kind storetest.Spent) int { return count(t, c, string(kind)) }
	})
}

// sweptBy names the adapter's own tables that another sweep than Collect empties, each with the case
// of TestIntegrationPostgres that fails when the sweep stops removing their rows; that test checks
// each such case is one of its own.
var sweptBy = map[string]string{
	"rate_limits": "TheSweepDropsOnlyFullBuckets", // SweepRateLimits (#902)
}

// Every table of the migrated schema is one a test shows Collect, or the adapter's own sweep, drops
// the old rows of, or one that cannot grow without bound (#933).
func everyTableIsCollectedOrBounded(t *testing.T, srv *server) {
	_, db := srv.open(t)
	rows, err := srv.conn(t, db).Query(ctx, `SELECT table_name FROM information_schema.tables
		WHERE table_schema = current_schema() AND table_type = 'BASE TABLE' ORDER BY table_name`)
	must(t, err)
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	must(t, err)
	storetest.CheckCollected(t, tables, true, slices.Collect(maps.Keys(sweptBy))...)
}

// While another replica collects (it holds the collect lock), Collect returns after one pass having
// deleted nothing, yet takes its store_writes value; once it is done, Collect deletes.
func collectSkipsWhileAnotherReplicaCollects(t *testing.T, srv *server) {
	s, db := srv.open(t)
	must(t, s.SpendLogin(ctx, sha256.Sum256([]byte("l")), t0, t0.Add(time.Minute)))
	holder, c := srv.conn(t, db), srv.conn(t, db)
	tx, err := holder.Begin(ctx)
	must(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", collectLock)
	must(t, err)

	quick, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	passes, err := s.collect(quick, t0.Add(time.Hour), collectBatch)
	must(t, err)
	if n := count(t, c, "spent_logins"); n != 1 || passes != 1 {
		t.Fatalf("Collect deleted %d rows in %d passes while another replica held the lock; want none in 1", 1-n, passes)
	}
	// It still takes its store_writes value: a replica that only ever loses the lock still has a mark.
	before := storeWrites(t, c)
	must(t, s.Collect(quick, t0.Add(time.Hour)))
	if got := storeWrites(t, c); got != before+1 || count(t, c, "spent_logins") != 1 {
		t.Fatalf("store_writes rose by %d while another replica collected, want 1 and nothing deleted", got-before)
	}
	must(t, tx.Rollback(ctx))
	must(t, s.Collect(ctx, t0.Add(time.Hour)))
	if n := count(t, c, "spent_logins"); n != 0 {
		t.Fatalf("%d spent logins after Collect, want 0", n)
	}
}

// A collection deletes batch rows a pass, each pass committed on its own (#1180): one cut short at
// its bound, here held on the last table, keeps the rows its earlier passes deleted, so a backlog
// still shrinks, and keeps its store_writes value; the next one finishes.
func aCollectionCutShortKeepsWhatItDeleted(t *testing.T, srv *server) {
	s, db := srv.open(t)
	spend(t, s, "l", 5)
	holder, c := srv.conn(t, db), srv.conn(t, db)
	tx, err := holder.Begin(ctx)
	must(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, "LOCK TABLE clients IN ACCESS EXCLUSIVE MODE")
	must(t, err)

	bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	before := storeWrites(t, c)
	if err := s.Collect(bounded, t0.Add(time.Hour)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Collect with clients locked: %v, want context.DeadlineExceeded", err)
	}
	if n := count(t, c, "spent_logins"); n != 0 {
		t.Fatalf("%d spent logins after a collection cut short on clients, want 0: their passes committed", n)
	}
	// Its store_writes value is taken before the passes, so a collection cut short still marks the
	// replica for restore detection.
	if got := storeWrites(t, c); got != before+1 {
		t.Fatalf("store_writes rose by %d in a collection cut short, want 1", got-before)
	}
	must(t, tx.Rollback(ctx))
	passes, err := s.collect(ctx, t0.Add(time.Hour), 2)
	must(t, err)
	if passes != 14 {
		t.Fatalf("%d passes, want one for each of the 14 statements, none with a full batch left", passes)
	}
	spend(t, s, "m", 5)
	if passes, err := s.collect(ctx, t0.Add(time.Hour), 2); err != nil || passes != 16 || count(t, c, "spent_logins") != 0 {
		t.Fatalf("%d passes, %v; want 16 (spent_logins in 2, 2, then 1 row) and no spent login left", passes, err)
	}
	if collectBatch != 10000 {
		t.Fatalf("collectBatch %d; want 10000 rows a pass", collectBatch)
	}
}

// verify-full is checked end to end: a server certificate from another CA, or for another host
// name, fails the connection.
func verifyFullRefusesAnotherCAOrHostName(t *testing.T, srv *server) {
	db := srv.newDatabase(t)
	other := filepath.Join(t.TempDir(), "other-ca.pem")
	must(t, os.WriteFile(other, testcert.Root(t), 0o600))

	wrongCA := *srv.Server
	wrongCA.CAFile = other
	_, err := Open(bounded(t), Options{DSN: wrongCA.DSN(db)})
	if _, ok := errors.AsType[x509.UnknownAuthorityError](err); !ok {
		t.Fatalf("another CA: err = %v, want an unknown authority", err)
	}

	// The certificate names 127.0.0.1 only. As an IP, ::1 would match no SAN either.
	wrongHost := *srv.Server
	wrongHost.Host = "localhost"
	_, err = Open(bounded(t), Options{DSN: wrongHost.DSN(db)})
	if _, ok := errors.AsType[x509.HostnameError](err); !ok {
		t.Fatalf("another host name: err = %v, want a host name mismatch", err)
	}
}

// Ping backs the readiness probe (ADR-0021 §10): it answers while the store is open and fails once
// it is closed.
func pingAnswersWhileOpenAndFailsAfterClose(t *testing.T, srv *server) {
	s, _ := srv.open(t)
	must(t, s.Ping(ctx))
	must(t, s.Close())
	if err := s.Ping(ctx); err == nil || !strings.HasPrefix(err.Error(), "postgres store: ping") {
		t.Fatalf("Ping after Close = %v, want the ping error", err)
	}
}

// A replica still on an older binary re-approves a consent with its own statement, which sets
// approved_at but not the columns its binary does not know. What they recorded must not survive:
// before v3, records_lifetime_at, since that binary's scopes followed the old rule (#363); before v4,
// the shown_lifetime columns, since its page may have shown less than the stored lifetime (#727).
func anOlderBinarysReapprovalDropsWhatItDoesNotRecord(t *testing.T, srv *server) {
	s, db := srv.open(t)
	for _, tc := range []struct {
		before int    // the first schema version the older binary does not know
		upsert string // its statement, bound to the key, scopes, approved_at and expires_at
		want   func(store.Consent) bool
	}{
		{3, `INSERT INTO consents (issuer, subject, client_id, redirect, resource, scopes, approved_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (issuer, subject, client_id, redirect, resource) DO UPDATE SET
			scopes = excluded.scopes, approved_at = excluded.approved_at, expires_at = excluded.expires_at`,
			func(c store.Consent) bool { return !c.RecordsLifetime }},
		{4, `INSERT INTO consents (issuer, subject, client_id, redirect, resource, scopes, approved_at, expires_at, records_lifetime_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $7)
		ON CONFLICT (issuer, subject, client_id, redirect, resource) DO UPDATE SET
			scopes = excluded.scopes, approved_at = excluded.approved_at, expires_at = excluded.expires_at,
			records_lifetime_at = excluded.records_lifetime_at`,
			func(c store.Consent) bool { return c.RecordsLifetime && c.Lifetime == 30*24*time.Hour }},
	} {
		// Later or earlier than the stored write: a replica's clock may lag, and only equality keeps it.
		for i, skew := range []time.Duration{time.Second, -time.Second} {
			k := store.ConsentKey{Issuer: "https://idp.example/v2.0", Subject: fmt.Sprintf("tid:alice-v%d-%d", tc.before, i), ClientID: "c",
				Redirect: "https://app.example/cb", Resource: "https://mcp.example.com/mcp"}
			must(t, s.RememberConsent(ctx, store.Consent{Key: k, Scopes: []string{"mcp"}, ApprovedAt: t0, ExpiresAt: t0.Add(time.Hour),
				RecordsLifetime: true, Lifetime: 89 * 24 * time.Hour}))
			reapproved := t0.Add(skew)
			_, err := srv.conn(t, db).Exec(ctx, tc.upsert, k.Issuer, k.Subject, k.ClientID, k.Redirect, k.Resource, []string{"mcp", "offline_access"}, reapproved, t0.Add(time.Hour))
			must(t, err)
			if got, err := s.Consent(ctx, k); err != nil || !tc.want(got) || !got.ApprovedAt.Equal(reapproved) {
				t.Fatalf("consent after a binary before v%d re-approved it %v off = %+v, %v", tc.before, skew, got, err)
			}
		}
	}
}

// Empty IdP tokens are stored as none (store.Grant: "Nil when there are none"), as the SQLite
// adapter stores them, whether they come with the grant or with a rotation.
func emptyIdPTokensReadBackAsNone(t *testing.T, srv *server) {
	s, _ := srv.open(t)
	g := grant("g", "tid:a")
	g.IdPTokens = []byte{}
	_, _, err := s.CreateGrant(ctx, g, 0)
	must(t, err)
	if got, err := s.Grant(ctx, "g"); err != nil || got.IdPTokens != nil {
		t.Fatalf("after CreateGrant: IdP tokens %#v, %v; want nil", got.IdPTokens, err)
	}
	old := store.RefreshToken{Hash: sha256.Sum256([]byte("old")), GrantID: "g", ClientID: "c", CreatedAt: t0, IdleExpiresAt: t0.Add(time.Hour)}
	must(t, s.PutRefreshToken(ctx, old))
	mid := store.RefreshToken{Hash: sha256.Sum256([]byte("mid")), GrantID: "g", ClientID: "c", CreatedAt: t0, IdleExpiresAt: t0.Add(time.Hour)}
	must(t, s.RotateRefreshToken(ctx, store.RotateRequest{Old: old.Hash, Next: mid, IdPTokens: []byte("sealed"), Now: t0}))
	next := store.RefreshToken{Hash: sha256.Sum256([]byte("next")), GrantID: "g", ClientID: "c", CreatedAt: t0, IdleExpiresAt: t0.Add(time.Hour)}
	must(t, s.RotateRefreshToken(ctx, store.RotateRequest{Old: mid.Hash, Next: next, IdPTokens: []byte{}, Now: t0}))
	if got, err := s.Grant(ctx, "g"); err != nil || got.IdPTokens != nil {
		t.Fatalf("after a rotation with empty IdP tokens: %#v, %v; want nil", got.IdPTokens, err)
	}
}

// aConsent is one remembered consent of tid:b, for the tests that check a new epoch forgets it.
var aConsent = store.Consent{Key: store.ConsentKey{Issuer: "i", Subject: "tid:b", ClientID: "c", Redirect: "r", Resource: "u"},
	Scopes: []string{"mcp"}, ApprovedAt: t0, ExpiresAt: t0.Add(time.Hour)}

// copyOf takes a pg_dump of database db, and restoreCopy puts it back with pg_restore, as an
// operator's backup and restore would, while the stores stay open.
func copyOf(t *testing.T, srv *server, db string) []byte {
	t.Helper()
	return srv.Exec(t, nil, "pg_dump", "--format=custom", "--dbname="+db)
}

func restoreCopy(t *testing.T, srv *server, db string, dump []byte) {
	t.Helper()
	srv.Exec(t, dump, "pg_restore", "--clean", "--if-exists", "--dbname="+db)
}

// A restore from a copy older than what both replicas saw committed: the first to check starts a new
// epoch and forgets the remembered consents, the other adopts it, and neither reports the restore
// again. The epoch goes up by one.
func aRestoreStartsOneEpochAcrossReplicas(t *testing.T, srv *server) {
	a, db := srv.open(t)
	b := srv.openOn(t, db)
	must(t, b.RememberConsent(ctx, aConsent))
	dump := copyOf(t, srv, db)
	_, _, err := a.CreateGrant(ctx, grant("ga", "tid:a"), 0)
	must(t, err)
	_, _, err = b.CreateGrant(ctx, grant("gb", "tid:b"), 0)
	must(t, err)
	for name, s := range map[string]*Store{"A": a, "B": b} {
		if restored, epoch, err := s.CheckRestore(ctx); err != nil || restored || epoch != 1 {
			t.Fatalf("%s before the restore: restored=%v epoch=%d, %v; want epoch 1, no restore", name, restored, epoch, err)
		}
	}
	restoreCopy(t, srv, db, dump)

	firstRestored, firstEpoch, err := a.CheckRestore(ctx)
	must(t, err)
	secondRestored, secondEpoch, err := b.CheckRestore(ctx)
	must(t, err)
	if !firstRestored || firstEpoch != 2 || secondRestored || secondEpoch != 2 {
		t.Fatalf("A restored=%v epoch=%d, B restored=%v epoch=%d; want A to start epoch 2 and B to adopt it",
			firstRestored, firstEpoch, secondRestored, secondEpoch)
	}
	if _, err := b.Consent(ctx, aConsent.Key); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the consent from the copy after the restore: %v, want it forgotten", err)
	}
	for name, s := range map[string]*Store{"A": a, "B": b} {
		if restored, epoch, err := s.CheckRestore(ctx); err != nil || restored || epoch != 2 {
			t.Fatalf("%s after the restore: restored=%v epoch=%d, %v; want epoch 2 and no second restore", name, restored, epoch, err)
		}
	}
	if g, _, err := a.CreateGrant(ctx, grant("after", "tid:a"), 0); err != nil || g.Epoch != 2 {
		t.Fatalf("a grant after the restore: %+v, %v; want epoch 2", g, err)
	}
}

// look is one check by s that must find no restore.
func look(t *testing.T, s *Store) {
	t.Helper()
	if restored, epoch, err := s.CheckRestore(ctx); err != nil || restored {
		t.Fatalf("a look with no restore: restored=%v epoch=%d, %v", restored, epoch, err)
	}
}

// lookFinds is one check by s that must find a restore and start epoch want.
func lookFinds(t *testing.T, s *Store, want int64) {
	t.Helper()
	if restored, epoch, err := s.CheckRestore(ctx); err != nil || !restored || epoch != want {
		t.Fatalf("a look after a restore: restored=%v epoch=%d, %v; want epoch %d started", restored, epoch, err, want)
	}
}

// openLogged opens a store on database db with its log in the returned buffer.
func openLogged(t *testing.T, srv *server, db string) (*Store, *logsink.Buffer) {
	t.Helper()
	logs := new(logsink.Buffer)
	s, err := Open(bounded(t), Options{DSN: srv.dsn(db), Log: slog.New(slog.NewJSONHandler(logs, nil))})
	must(t, err)
	t.Cleanup(func() { _ = s.Close() })
	return s, logs
}

// refuseOn makes the database refuse op, INSERT or UPDATE, on table until the returned function is called.
func refuseOn(t *testing.T, srv *server, db, op, table string) (allow func()) {
	t.Helper()
	c := srv.conn(t, db)
	_, err := c.Exec(ctx, `CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused by the test'; END $$;
		CREATE TRIGGER refuse BEFORE `+op+` ON `+table+` FOR EACH ROW EXECUTE FUNCTION refuse()`)
	must(t, err)
	return func() {
		t.Helper()
		_, err := c.Exec(ctx, "DROP TRIGGER refuse ON "+table)
		must(t, err)
	}
}

// spend makes n writes, named apart from another call's.
func spend(t *testing.T, s *Store, name string, n int) {
	t.Helper()
	for i := range n {
		must(t, s.SpendLogin(ctx, sha256.Sum256(fmt.Appendf(nil, "%s%d", name, i)), t0, t0.Add(time.Minute)))
	}
}

// Restores that leave the store_writes sequence at or above each replica's mark (#1318): the copy is
// two heartbeats old, so each is found by them, and two replicas still start one epoch.
func aRestoreTheSequenceCannotShowIsFound(t *testing.T, srv *server) {
	for _, tc := range []struct {
		name         string
		lost, writes func(t *testing.T, s *Store, db string) // between the copy and the restore; after the restore
	}{
		{name: "nothing was written after the copy"},
		{name: "only a command's write is lost", lost: func(t *testing.T, _ *Store, db string) {
			command := srv.openOn(t, db)
			_, err := command.RevokeSubject(ctx, "tid:a", t0.Add(time.Minute), t0.Add(time.Minute))
			must(t, err)
			must(t, command.Close())
		}},
		{name: "more writes followed the restore than it lost",
			lost:   func(t *testing.T, s *Store, _ string) { spend(t, s, "lost", 20) },
			writes: func(t *testing.T, s *Store, _ string) { spend(t, s, "after", 21) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, db := srv.open(t)
			b := srv.openOn(t, db)
			_, _, err := a.CreateGrant(ctx, grant("g", "tid:a"), 0)
			must(t, err)
			look(t, a)
			look(t, b)
			dump := copyOf(t, srv, db)
			if tc.lost != nil {
				tc.lost(t, a, db)
			}
			for range 2 {
				look(t, a)
				look(t, b)
			}
			restoreCopy(t, srv, db, dump)
			if tc.writes != nil {
				tc.writes(t, a, db)
			}
			lookFinds(t, a, 2)
			if restored, epoch, err := b.CheckRestore(ctx); err != nil || restored || epoch != 2 {
				t.Fatalf("B after the restore: restored=%v epoch=%d, %v; want it to adopt epoch 2", restored, epoch, err)
			}
			look(t, a)
			look(t, b)
		})
	}
}

// A restore followed by one from a copy newer than the first: the sequence is then past the mark,
// which went back with the first, but the heartbeat is older than the one stored since. It is found also
// when that one was never stored: the copy's is from before the new epoch.
func aSecondRestoreFromANewerCopyIsFoundToo(t *testing.T, srv *server) {
	for _, tc := range []struct {
		name    string
		refused bool // the heartbeat after the first restore's new epoch
	}{{"after a new heartbeat", false}, {"before one was stored", true}} {
		t.Run(tc.name, func(t *testing.T) {
			s, db := srv.open(t)
			look(t, s)
			older := copyOf(t, srv, db)
			spend(t, s, "a", 20)
			look(t, s)
			newer := copyOf(t, srv, db)
			spend(t, s, "b", 5)
			look(t, s)
			restoreCopy(t, srv, db, older)
			if tc.refused {
				refuseOn(t, srv, db, "INSERT", "meta") // until the next restore replaces the table
			}
			lookFinds(t, s, 2)
			restoreCopy(t, srv, db, newer)
			lookFinds(t, s, 3)
		})
	}
}

// A heartbeat that fails right after the new epoch is no second restore: the replica then expects no row,
// and the copy's went with the epoch.
func aRestoreStartsOneEpochWhenTheHeartbeatAfterItFails(t *testing.T, srv *server) {
	s, db := srv.open(t)
	look(t, s)
	dump := copyOf(t, srv, db)
	look(t, s)
	look(t, s)
	restoreCopy(t, srv, db, dump)
	allow := refuseOn(t, srv, db, "INSERT", "meta")
	lookFinds(t, s, 2)
	var left int
	must(t, srv.conn(t, db).QueryRow(ctx, "SELECT count(*) FROM meta WHERE key = $1", s.heart.key).Scan(&left))
	if left != 0 {
		t.Fatal("this replica has a heartbeat in the store: the copy's, or one the trigger did not refuse")
	}
	allow()
	look(t, s)
	look(t, s)
}

// A new epoch that fails, here one only the heartbeat called for, leaves the restore to be found by the
// next look.
func aRestoreWhoseNewEpochFailsIsFoundAgain(t *testing.T, srv *server) {
	s, db := srv.open(t)
	look(t, s)
	dump := copyOf(t, srv, db)
	look(t, s)
	look(t, s)
	restoreCopy(t, srv, db, dump)
	allow := refuseOn(t, srv, db, "UPDATE", "meta")
	if restored, _, err := s.CheckRestore(ctx); err == nil || restored || !strings.Contains(err.Error(), "new epoch: ") {
		t.Fatalf("restored=%v, %v; want the new epoch's error", restored, err)
	}
	allow()
	lookFinds(t, s, 2)
}

// A replica that adopted an epoch another process started knows it for its own: a later restore to a
// copy with that epoch is a new one, not one another replica has dealt with.
func aRestoreAfterAnAdoptedEpochStartsTheNext(t *testing.T, srv *server) {
	s, db := srv.open(t)
	_, err := srv.openOn(t, db).NewEpoch(ctx)
	must(t, err)
	look(t, s) // adopts epoch 2
	dump := copyOf(t, srv, db)
	look(t, s)
	look(t, s)
	restoreCopy(t, srv, db, dump)
	lookFinds(t, s, 3)
}

// A heartbeat the database refuses is the look's error, so that the server logs it, and counts as not
// stored: the looks after it find neither a restore nor a lost heartbeat.
func aFailedHeartbeatIsReportedAndNotTakenAsStored(t *testing.T, srv *server) {
	db := srv.newDatabase(t)
	s, logs := openLogged(t, srv, db)
	look(t, s)
	look(t, s)
	allow := refuseOn(t, srv, db, "UPDATE", "meta")
	for range 2 {
		if _, found, err := s.FindRestore(ctx); err == nil || found {
			t.Errorf("a look whose heartbeat fails: found=%v, %v; want its error and no restore", found, err)
		}
	}
	allow()
	look(t, s)
	if out := logs.String(); out != "" {
		t.Errorf("warned although no heartbeat was lost:\n%s", out)
	}
}

// An earlier heartbeat of this replica that lands between a look and its heartbeat stays: the one that
// found it there is not taken as stored, or the next look would read the earlier one as a restore.
func aHeartbeatThatLandsLateIsNoRestore(t *testing.T, srv *server) {
	s, db := srv.open(t)
	look(t, s)
	held := s.heart.last // what the look judged
	_, err := srv.conn(t, db).Exec(ctx, "UPDATE meta SET value = $1 WHERE key = $2", s.heart.next(time.Now()), s.heart.key)
	must(t, err)
	must(t, s.beat(ctx, held, time.Now()))
	look(t, s)
}

// A replica that has not looked for days and finds its row gone cannot tell a restore from Collect, so
// it warns once, naming the command, and signs nobody out.
func aReplicaSuspendedForDaysWarnsThatItCannotTell(t *testing.T, srv *server) {
	s, logs := openLogged(t, srv, srv.newDatabase(t))
	s.heart.last, s.heart.prev = time.Now().Add(-heartbeatRetention).UnixMicro(), 1
	look(t, s)
	look(t, s)
	if out := logs.String(); strings.Count(out, `"reason":"store_heartbeat_expired"`) != 1 || !strings.Contains(out, "byward store new-epoch --yes") {
		t.Errorf("want one warning naming new-epoch:\n%s", out)
	}
}

// Heartbeats run at READ COMMITTED also where the database's default is SERIALIZABLE, so they make no
// other write retry.
func heartbeatsRunAtReadCommittedWhateverTheDefault(t *testing.T, srv *server) {
	_, db := srv.open(t)
	_, err := srv.conn(t, db).Exec(ctx, `CREATE FUNCTION rc() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
		IF current_setting('transaction_isolation') <> 'read committed' THEN RAISE EXCEPTION 'at %', current_setting('transaction_isolation'); END IF;
		RETURN NEW; END $$;
		CREATE TRIGGER rc BEFORE INSERT OR UPDATE ON meta FOR EACH ROW EXECUTE FUNCTION rc()`)
	must(t, err)
	s := srv.openOn(t, db, "options=-c%20default_transaction_isolation%3Dserializable")
	// The control takesRunAtReadCommittedWhateverTheDefault has: the default is in force.
	var isolation string
	must(t, s.pool.QueryRow(ctx, "SELECT current_setting('transaction_isolation')").Scan(&isolation))
	if isolation != "serializable" {
		t.Fatalf("default isolation %q; want serializable", isolation)
	}
	look(t, s) // inserts the row
	look(t, s) // updates it
}

// A replica that has stored one heartbeat and then finds no row only warns, as an idle failover within
// 5 s of its start leaves the same. A write of its own that is lost is a restore even then, and so is
// one that a replica running for longer finds; the new one adopts its epoch.
func aNewReplicasSingleHeartbeatIsNoProofOfARestore(t *testing.T, srv *server) {
	for _, tc := range []struct {
		name             string
		ownWrite, longer bool
		restored         bool // by the new replica
		epoch            int64
	}{
		{"alone", false, false, false, 1},
		{"it lost a write of its own", true, false, true, 2},
		{"another replica has run for longer", false, true, false, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := srv.newDatabase(t)
			older := srv.openOn(t, db)
			if tc.longer {
				look(t, older)
			}
			dump := copyOf(t, srv, db)
			s, logs := openLogged(t, srv, db)
			if tc.ownWrite {
				spend(t, s, "own", 1)
			}
			look(t, s)
			if tc.longer {
				look(t, older)
				look(t, older)
			}
			restoreCopy(t, srv, db, dump)
			if tc.longer {
				lookFinds(t, older, 2)
			}
			restored, epoch, err := s.CheckRestore(ctx)
			if err != nil || restored != tc.restored || epoch != tc.epoch {
				t.Fatalf("the new replica: restored=%v epoch=%d, %v; want %v, epoch %d", restored, epoch, err, tc.restored, tc.epoch)
			}
			if warned := strings.Contains(logs.String(), `"reason":"store_heartbeat_lost"`); warned == tc.restored {
				t.Errorf("warned of a lost heartbeat: %v, want it only without a restore:\n%s", warned, logs.String())
			}
			look(t, s)
		})
	}
}

// A restore that lands after a look has judged the store and before its heartbeat is stored: the
// heartbeat leaves the copy's row as it is, or stays away with it, so the next look still finds the restore.
func aRestoreBetweenALookAndItsHeartbeatIsFound(t *testing.T, srv *server) {
	for _, tc := range []struct {
		name  string
		looks int // before the copy
	}{{"the copy has a heartbeat of this replica", 1}, {"it has none", 0}} {
		t.Run(tc.name, func(t *testing.T) {
			s, db := srv.open(t)
			for range tc.looks {
				look(t, s)
			}
			dump := copyOf(t, srv, db)
			for range 3 {
				look(t, s)
			}
			held := s.heart.last // what the look judged
			restoreCopy(t, srv, db, dump)
			must(t, s.beat(ctx, held, time.Now()))
			lookFinds(t, s, 2)
			look(t, s)
		})
	}
}

// An asynchronous failover can lose a replica's own write and leave the sequence above its mark, as
// PostgreSQL logs the sequence up to 32 values ahead: seen on 18.4 with a standby cut off before the
// last writes, then promoted. So the heartbeat alone decides. Losing one warns, with what to repeat,
// and signs nobody out: an idle store loses as much. Losing two is a restore. A loss within one
// heartbeat leaves no trace, a known gap (docs/security-posture.md). No API loses a committed row, so the
// older values put back and setval stand in for the failover.
func onlyTheHeartbeatShowsWhatAFailoverLost(t *testing.T, srv *server) {
	for _, tc := range []struct {
		back             int // heartbeats lost
		restored, warned bool
	}{{0, false, false}, {1, false, true}, {2, true, false}} {
		t.Run(fmt.Sprint(tc.back, " heartbeats lost"), func(t *testing.T) {
			db := srv.newDatabase(t)
			s, logs := openLogged(t, srv, db)
			c := srv.conn(t, db)
			var held []int64
			for range 3 {
				look(t, s)
				var v int64
				must(t, c.QueryRow(ctx, "SELECT value FROM meta WHERE key = $1", s.heart.key).Scan(&v))
				held = append(held, v)
			}
			spend(t, s, "lost", 2)
			_, err := c.Exec(ctx, "DELETE FROM spent_logins")
			must(t, err)
			_, err = c.Exec(ctx, "UPDATE meta SET value = $1 WHERE key = $2", held[len(held)-1-tc.back], s.heart.key)
			must(t, err)
			_, err = c.Exec(ctx, "SELECT setval('store_writes', $1)", storeWrites(t, c)+28)
			must(t, err)
			if restored, _, err := s.CheckRestore(ctx); err != nil || restored != tc.restored {
				t.Fatalf("restored=%v, %v; want %v", restored, err, tc.restored)
			}
			look(t, s)
			out, want := logs.String(), 0
			if tc.warned {
				want = 1
			}
			if n := strings.Count(out, `"reason":"store_heartbeat_lost"`); n != want || tc.warned && (!strings.Contains(out, "may be lost too") || !strings.Contains(out, "byward revoke-all --yes")) {
				t.Errorf("%d warnings, want %d, saying that writes may be lost and naming revoke-all:\n%s", n, want, out)
			}
		})
	}
}

// Only a replica's looks store a heartbeat, one row each, and take no store_writes value: an operator
// command, which looks for no restore, leaves none.
func onlyAReplicasLooksStoreItsHeartbeat(t *testing.T, srv *server) {
	s, db := srv.open(t)
	c := srv.conn(t, db)
	rows := func() (n int) {
		must(t, c.QueryRow(ctx, "SELECT count(*) FROM meta WHERE key LIKE $1", heartbeatPrefix+"%").Scan(&n))
		return n
	}
	if _, err := s.NewEpoch(ctx); err != nil {
		t.Fatal(err)
	}
	if n := rows(); n != 0 {
		t.Fatalf("%d heartbeats after an operator's new epoch, want none", n)
	}
	before := storeWrites(t, c)
	look(t, s)
	look(t, s)
	if n, got := rows(), storeWrites(t, c); n != 1 || got != before {
		t.Fatalf("after two looks: %d heartbeats and %d store_writes values taken, want 1 and none", n, got-before)
	}
}

// Collect drops the heartbeat of a replica gone for 7 days and no other row of meta.
func collectDropsOnlyOldHeartbeats(t *testing.T, srv *server) {
	s, db := srv.open(t)
	c := srv.conn(t, db)
	now := time.Now()
	_, err := c.Exec(ctx, "INSERT INTO meta (key, value) VALUES ('heartbeat:old', $1), ('heartbeat:young', $2)",
		now.Add(-heartbeatRetention).UnixMicro(), now.Add(-heartbeatRetention+time.Minute).UnixMicro())
	must(t, err)
	must(t, s.Collect(ctx, now))
	rows, err := c.Query(ctx, "SELECT key FROM meta ORDER BY key")
	must(t, err)
	keys, err := pgx.CollectRows(rows, pgx.RowTo[string])
	must(t, err)
	if want := []string{"epoch", "heartbeat:young"}; !slices.Equal(keys, want) {
		t.Fatalf("meta after Collect: %v, want %v", keys, want)
	}
}

// A replica whose first check comes after the restore still starts the new epoch: it has seen the
// epoch since Open.
func aReplicasFirstCheckFindsARestore(t *testing.T, srv *server) {
	s, db := srv.open(t)
	dump := copyOf(t, srv, db)
	_, _, err := s.CreateGrant(ctx, grant("g", "tid:a"), 0)
	must(t, err)
	restoreCopy(t, srv, db, dump)
	// As watchRestore calls it: the read, then the write with the epoch the read saw.
	seen, found, err := s.FindRestore(ctx)
	if err != nil || !found || seen != 1 {
		t.Fatalf("the first check after a restore: found=%v seen=%d, %v; want a restore found, epoch 1 seen", found, seen, err)
	}
	if restored, epoch, err := s.StartEpoch(ctx, seen); err != nil || !restored || epoch != 2 {
		t.Fatalf("StartEpoch after a restore: restored=%v epoch=%d, %v; want epoch 2 started", restored, epoch, err)
	}
	if _, found, err := s.FindRestore(ctx); err != nil || found {
		t.Fatalf("the check after the new epoch: found=%v, %v; want none", found, err)
	}
}

// A collection skips an expired row that a write holds, instead of waiting on it (#1180): the next
// collection gets it.
func aCollectionSkipsARowAWriteHolds(t *testing.T, srv *server) {
	s, db := srv.open(t)
	held := sha256.Sum256([]byte("held"))
	must(t, s.SpendLogin(ctx, held, t0, t0.Add(time.Minute)))
	must(t, s.SpendLogin(ctx, sha256.Sum256([]byte("free")), t0, t0.Add(time.Minute)))
	holder, c := srv.conn(t, db), srv.conn(t, db)
	tx, err := holder.Begin(ctx)
	must(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, "SELECT 1 FROM spent_logins WHERE hash = $1 FOR UPDATE", held[:])
	must(t, err)

	quick, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if _, err := s.collect(quick, t0.Add(time.Hour), collectBatch); err != nil {
		t.Fatalf("collect with a row held: %v, want it skipped, not waited on", err)
	}
	if n := count(t, c, "spent_logins"); n != 1 {
		t.Fatalf("%d spent logins left, want only the held one", n)
	}
}

// A replica restarted after the copy, which has made no write of its own, still finds the restore:
// its first collection gave it a mark (#1180). Without it, refresh tokens rotated or revoked after
// the copy would work again, and no store_restored event would be recorded.
func aRestartedReplicasCollectionMarksItForARestore(t *testing.T, srv *server) {
	a, db := srv.open(t)
	dump := copyOf(t, srv, db)
	_, _, err := a.CreateGrant(ctx, grant("g", "tid:a"), 0)
	must(t, err)
	must(t, a.Close())
	b := srv.openOn(t, db)      // the restarted replica
	must(t, b.Collect(ctx, t0)) // runBackground collects at once
	restoreCopy(t, srv, db, dump)
	lookFinds(t, b, 2)
}

// After a crash the sequence may lose values no transaction committed (postgresql.org/docs/current/
// functions-sequence.html): the mark holds only committed values, so that is no restore. No API
// loses a sequence value, so setval stands in for the crash.
func aValueLostInACrashIsNoRestore(t *testing.T, s0 *server) {
	s, db := s0.open(t)
	_, _, err := s.CreateGrant(ctx, grant("g", "tid:a"), 0)
	must(t, err)
	c := s0.conn(t, db)
	var committed int64
	must(t, c.QueryRow(ctx, "SELECT last_value FROM store_writes").Scan(&committed))
	if _, _, err := s.CheckRestore(ctx); err != nil { // the replica sees the values taken so far
		t.Fatal(err)
	}
	tx, err := c.Begin(ctx)
	must(t, err)
	for range 3 {
		_, err = tx.Exec(ctx, "SELECT nextval('store_writes')")
		must(t, err)
	}
	must(t, tx.Rollback(ctx))
	if restored, _, err := s.CheckRestore(ctx); err != nil || restored {
		t.Fatalf("with uncommitted values taken: restored=%v, %v", restored, err)
	}
	_, err = c.Exec(ctx, "SELECT setval('store_writes', $1)", committed) // the crash loses them
	must(t, err)
	if restored, epoch, err := s.CheckRestore(ctx); err != nil || restored || epoch != 1 {
		t.Fatalf("after losing uncommitted values: restored=%v epoch=%d, %v; want no restore", restored, epoch, err)
	}
}

// Checks while the same replica writes never find a restore: the mark is read before the sequence.
func concurrentWritesAreNoRestore(t *testing.T, srv *server) {
	s, _ := srv.open(t)
	done := make(chan struct{})
	var wg sync.WaitGroup
	for w := range 4 {
		wg.Go(func() {
			for i := 0; ; i++ {
				select {
				case <-done:
					return
				default:
				}
				_ = s.SpendLogin(ctx, sha256.Sum256(fmt.Appendf(nil, "%d-%d", w, i)), t0, t0.Add(time.Minute))
			}
		})
	}
	defer func() { close(done); wg.Wait() }()
	for range 300 {
		if restored, _, err := s.CheckRestore(ctx); err != nil || restored {
			t.Fatalf("a check during writes: restored=%v, %v; want no restore", restored, err)
		}
	}
}

// new-epoch starts one epoch each time and forgets the remembered consents; a running replica
// adopts it at its next check without reporting a restore of its own.
func newEpochStartsAnEpochEachTimeThatRunningReplicasAdopt(t *testing.T, srv *server) {
	running, db := srv.open(t)
	_, _, err := running.CreateGrant(ctx, grant("g", "tid:a"), 0)
	must(t, err)
	must(t, running.RememberConsent(ctx, aConsent))
	if _, _, err := running.CheckRestore(ctx); err != nil {
		t.Fatal(err)
	}
	operator := srv.openOn(t, db)
	for want := int64(2); want <= 3; want++ {
		if got, err := operator.NewEpoch(ctx); err != nil || got != want {
			t.Fatalf("NewEpoch = %d, %v; want %d", got, err, want)
		}
	}
	if _, err := running.Consent(ctx, aConsent.Key); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a consent after new-epoch: %v, want it forgotten", err)
	}
	if restored, epoch, err := running.CheckRestore(ctx); err != nil || restored || epoch != 3 {
		t.Fatalf("the running replica: restored=%v epoch=%d, %v; want it to adopt epoch 3 without a restore", restored, epoch, err)
	}
	old := store.RefreshToken{Hash: sha256.Sum256([]byte("old")), GrantID: "g", ClientID: "c", CreatedAt: t0, IdleExpiresAt: t0.Add(time.Hour)}
	must(t, running.PutRefreshToken(ctx, old))
	if _, err := running.RefreshToken(ctx, old.Hash, t0); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a refresh token of a grant from epoch 1: %v, want ErrNotFound", err)
	}
}

// Describe, for the startup log, names the host, the database and the TLS mode, never the password:
// verify-full normally, off for a plaintext connection development mode accepted.
func describeNamesTheDatabaseAndItsTLSNeverThePassword(t *testing.T, srv *server) {
	s, db := srv.open(t)
	dsn := strings.Replace(srv.DSN(db), "sslmode=verify-full", "sslmode=disable", 1)
	p, err := Open(bounded(t), Options{DSN: dsn, AllowPlaintext: true})
	must(t, err)
	t.Cleanup(func() { _ = p.Close() })
	for _, tc := range []struct {
		s   *Store
		tls string
	}{{s, "tls=verify-full"}, {p, "tls=off"}} {
		d := tc.s.Describe()
		if !strings.Contains(d, "host=127.0.0.1") || !strings.Contains(d, "dbname="+db) || !strings.Contains(d, tc.tls) ||
			strings.Contains(d, srv.Password) {
			t.Fatalf("Describe() = %q, want host, database and %s, and no password", d, tc.tls)
		}
	}
}

func count(t *testing.T, c *pgx.Conn, table string) (n int) {
	t.Helper()
	must(t, c.QueryRow(ctx, "SELECT count(*) FROM "+pgx.Identifier{table}.Sanitize()).Scan(&n))
	return n
}

func version(t *testing.T, c *pgx.Conn) (v int) {
	t.Helper()
	must(t, c.QueryRow(ctx, "SELECT version FROM schema_version").Scan(&v))
	return v
}

func loadFixture(t *testing.T, c *pgx.Conn, v int) {
	t.Helper()
	script, err := os.ReadFile(fixturePath(v))
	must(t, err)
	if _, err := c.Exec(ctx, string(script)); err != nil {
		t.Fatalf("load fixture v%d: %v", v, err)
	}
}

// schemaOf lists the schema's columns, constraints, indexes, sequences and each table's
// persistence (p logged, u UNLOGGED), one line each, sorted.
func schemaOf(t *testing.T, c *pgx.Conn) []string {
	t.Helper()
	rows, err := c.Query(ctx, `
		SELECT 'column ' || table_name || '.' || column_name || ' ' || data_type || ' ' || is_nullable || ' ' ||
			coalesce(column_default, '') || ' ' || is_identity
			FROM information_schema.columns WHERE table_schema = current_schema()
		UNION ALL SELECT 'constraint ' || conrelid::regclass || ' ' || conname || ': ' || pg_get_constraintdef(oid)
			FROM pg_constraint WHERE connamespace = current_schema()::regnamespace
		UNION ALL SELECT 'index ' || indexname || ': ' || indexdef FROM pg_indexes WHERE schemaname = current_schema()
		UNION ALL SELECT 'sequence ' || sequence_name FROM information_schema.sequences WHERE sequence_schema = current_schema()
		UNION ALL SELECT 'table ' || relname || ' ' || relpersistence::text FROM pg_class
			WHERE relkind = 'r' AND relnamespace = current_schema()::regnamespace
		ORDER BY 1`)
	must(t, err)
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	must(t, err)
	return out
}

// A reuse whose revocation cannot be written fails the call and rolls back: the grant and its user's
// consent to its client survive, and the caller never sees ErrReused for a revocation that did not
// happen.
func aReuseWhoseRevocationFailsReportsTheFailureAndKeepsTheGrant(t *testing.T, srv *server) {
	s, db := srv.open(t)
	if _, _, err := s.CreateGrant(ctx, grant("g", "tid:alice"), 0); err != nil {
		t.Fatal(err)
	}
	tok := func(n byte) store.RefreshToken {
		return store.RefreshToken{Hash: sha256.Sum256([]byte{n}), GrantID: "g", ClientID: "c", CreatedAt: t0, IdleExpiresAt: t0.Add(time.Hour)}
	}
	consent := store.Consent{Key: store.ConsentKey{Issuer: "https://idp.example/v2.0", Subject: "tid:alice", ClientID: "c",
		Redirect: "http://127.0.0.1/callback", Resource: "https://mcp.example.com/mcp"},
		Scopes: []string{"mcp"}, ApprovedAt: t0, ExpiresAt: t0.Add(24 * time.Hour)}
	must(t, s.RememberConsent(ctx, consent))
	must(t, s.PutRefreshToken(ctx, tok(1)))
	must(t, s.RotateRefreshToken(ctx, store.RotateRequest{Old: tok(1).Hash, Next: tok(2), Now: t0.Add(time.Minute)}))
	refuseOn(t, srv, db, "INSERT", "revocations")
	err := s.RotateRefreshToken(ctx, store.RotateRequest{Old: tok(1).Hash, Next: tok(3), Now: t0.Add(2 * time.Minute)})
	if err == nil || errors.Is(err, store.ErrReused) || !strings.Contains(err.Error(), "refused by the test") {
		t.Fatalf("reuse with a failing revocation = %v, want the trigger's refusal", err)
	}
	if _, err := s.Grant(ctx, "g"); err != nil {
		t.Fatalf("grant after the failed reuse: %v, want it kept", err)
	}
	if _, err := s.Consent(ctx, consent.Key); err != nil {
		t.Fatalf("consent after the failed reuse: %v, want it kept", err)
	}
}

// gatewayEvent is a tools list change of resource g for caller, heard by replica r; as event in
// internal/store/storetest/events.go.
func gatewayEvent(caller, r string) store.Event {
	return store.Event{Resource: "g", Caller: caller, Upstream: "a", Kind: "tools", Replica: r, At: time.Now()}
}

// nextIDs is the numbers c.Next returns; as next in internal/store/events_test.go.
func nextIDs(t *testing.T, c *store.EventCursor) []int64 {
	t.Helper()
	events, err := c.Next(ctx)
	must(t, err)
	var ids []int64
	for _, e := range events {
		ids = append(ids, e.ID)
	}
	return ids
}

// An event whose insert took its number first but committed after a later-numbered one is still
// read, once (ADR-0036 §10, P5-7): replica A's insert is held uncommitted while replica B's commits.
func anEventCommittedOutOfOrderIsStillRead(t *testing.T, srv *server) {
	s, db := srv.open(t)
	cursor := store.NewEventCursor(s)
	if got := nextIDs(t, cursor); len(got) != 0 {
		t.Fatalf("the first read: %v, want nothing", got)
	}
	held := srv.conn(t, db)
	tx, err := held.Begin(ctx)
	must(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	var first int64
	must(t, tx.QueryRow(ctx, `INSERT INTO gateway_events (resource, caller, upstream, kind, replica, at)
		VALUES ('g', 'tid:alice', 'a', 'tools', 'A', now()) RETURNING id`).Scan(&first))
	second, err := s.PublishEvent(ctx, gatewayEvent("tid:bob", "B"))
	must(t, err)
	if second <= first {
		t.Fatalf("B's event is numbered %d, not after A's %d", second, first)
	}
	if got := nextIDs(t, cursor); !slices.Equal(got, []int64{second}) {
		t.Fatalf("while A's insert is uncommitted: %v, want B's %d alone", got, second)
	}
	must(t, tx.Commit(ctx))
	if got := nextIDs(t, cursor); !slices.Equal(got, []int64{first}) {
		t.Fatalf("once A's insert committed: %v, want A's %d", got, first)
	}
	if got := nextIDs(t, cursor); len(got) != 0 {
		t.Fatalf("read again: %v, want nothing", got)
	}
}

// pg_dump keeps the events and their identity's value, so a restore takes the numbers back to the
// copy's: the next events published are numbered as ones the cursor read before the restore. With
// one, the cursor sees its highest read above the store's newest; with as many as it read after the
// copy, the newest is back at its highest read, and a number holding another event tells it. Either
// way it reads every event the store holds, then the new ones (ADR-0036 §10, the events cursor).
func aCursorReadsEveryEventARestoreHoldsThenTheNewOnes(t *testing.T, srv *server) {
	for _, published := range []int{1, 3} {
		t.Run(fmt.Sprint(published, " published after the restore"), func(t *testing.T) {
			s, db := srv.open(t)
			cursor := store.NewEventCursor(s)
			nextIDs(t, cursor)
			copied, err := s.PublishEvent(ctx, gatewayEvent("tid:alice", "A"))
			must(t, err)
			dump := copyOf(t, srv, db)
			for range 3 {
				_, err := s.PublishEvent(ctx, gatewayEvent("tid:bob", "A"))
				must(t, err)
			}
			if got := nextIDs(t, cursor); !slices.Equal(got, []int64{copied, copied + 1, copied + 2, copied + 3}) {
				t.Fatalf("before the restore: %v, want %d to %d", got, copied, copied+3)
			}
			restoreCopy(t, srv, db, dump)
			want := []int64{copied}
			for range published {
				after, err := s.PublishEvent(ctx, gatewayEvent("tid:carol", "B"))
				must(t, err)
				want = append(want, after)
			}
			if want[1] != copied+1 {
				t.Fatalf("the first event after the restore is numbered %d, want %d: the copy's identity value", want[1], copied+1)
			}
			if got := nextIDs(t, cursor); !slices.Equal(got, want) {
				t.Fatalf("after the restore: %v, want the copy's %d and the new ones, %v", got, copied, want)
			}
		})
	}
}
