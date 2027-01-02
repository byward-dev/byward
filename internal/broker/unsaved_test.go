package broker

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/store"
)

// reusedWhileDown is a grant whose rotated refresh token was presented again past the grace while
// the store could not revoke: its ID, and the tokens its client holds.
func (e *env) reusedWhileDown(t *testing.T) (grantID string, tokens map[string]any) {
	t.Helper()
	first := e.offline(t)
	grantID = lastGrant(e.st)
	_, tokens = e.refresh(t, first["refresh_token"].(string), "")
	e.now = e.now.Add(time.Minute)
	e.st.Fail(errStoreDown, "RevokeGrant")
	if res, body := e.refresh(t, first["refresh_token"].(string), ""); res.StatusCode != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("the reuse: %d %v, want 400 invalid_grant", res.StatusCode, body)
	}
	return grantID, tokens
}

// outcomes are the grant_revoked records' outcomes, in order.
func (e *env) outcomes(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, rec := range e.auditEvents(t, "grant_revoked") {
		out = append(out, rec["outcome"].(string))
	}
	return out
}

// A revocation the store fails ends the grant here at once and is recorded as failed; once the store
// is back a retry ends it everywhere, recorded as the same revocation (#1319).
func TestARevocationTheStoreFailedIsRetriedUntilItIsSaved(t *testing.T) {
	e := newEnv(t)
	grantID, held := e.reusedWhileDown(t)
	want := map[string]any{"outcome": "failure", "reason": reasonRefreshReused, "client_id": clientID, "grant_id": grantID}
	e.oneAuditEvent(t, "grant_revoked", want)
	if e.valid(t, held["access_token"].(string)) {
		t.Fatal("the grant's access token still works on the replica that saw the reuse")
	}

	if err := e.b.RetryRevocations(t.Context()); !errors.Is(err, errStoreDown) {
		t.Fatalf("a retry while the store is down: %v, want the store's error", err)
	}
	e.now = e.now.Add(store.GrantRevocationRetention + time.Minute) // longer than the deny list keeps its own entry
	if err := e.b.RetryRevocations(t.Context()); !errors.Is(err, errStoreDown) {
		t.Fatalf("a later retry: %v, want the store's error", err)
	}
	_, renewed := e.otherReplica(t).refresh(t, held["refresh_token"].(string), "") // which the other replica still grants
	if e.valid(t, renewed["access_token"].(string)) {
		t.Fatal("an access token issued meanwhile works on the replica that saw the reuse")
	}
	if got := e.outcomes(t); !slices.Equal(got, []string{"failure"}) {
		t.Fatalf("outcomes %v, want the failure once", got)
	}

	e.st.Fail(nil, "RevokeGrant")
	if err := e.b.RetryRevocations(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !e.grantGone(t, grantID) || e.otherReplica(t).valid(t, renewed["access_token"].(string)) {
		t.Fatal("the grant still works after the retry that saved its revocation")
	}
	revs, err := e.st.Revocations(t.Context())
	// The retry's time, not the decision's: the store drops the record GrantRevocationRetention after
	// it, and the tokens issued meanwhile need it until they expire.
	if err != nil || !slices.ContainsFunc(revs, func(r store.Revocation) bool { return r.GrantID == grantID && r.At.Equal(e.now) }) {
		t.Fatalf("saved revocations %+v, %v; want the grant's at the retry's time, %v", revs, err, e.now)
	}
	want["outcome"] = "success"
	recs := e.auditEvents(t, "grant_revoked")
	if len(recs) != 2 {
		t.Fatalf("%d grant_revoked records, want the failure and then the success: %v", len(recs), recs)
	}
	wantFields(t, "grant_revoked", recs[1], want)
	if left := e.b.unsaved.list(); len(left) != 0 {
		t.Fatalf("still held after it was saved: %v", left)
	}
}

// Another request that finds the grant to be revoked while it waits for a retry adds no entry and no
// second failure record, and one whose write works takes the grant off the list.
func TestAGrantWaitsForItsRetryOnce(t *testing.T) {
	e := newEnv(t)
	grantID, held := e.reusedWhileDown(t)
	again := func() {
		t.Helper()
		r := formRequest("/token", nil)
		e.b.revoke(r, clientID, grantID, e.now, reasonRefreshReused)
	}
	again()
	if got, list := e.outcomes(t), e.b.unsaved.list(); !slices.Equal(got, []string{"failure"}) || len(list) != 1 {
		t.Fatalf("outcomes %v, %d held; want one failure and one entry", got, len(list))
	}
	e.st.Fail(nil, "RevokeGrant")
	if res := e.revokeToken(t, held["refresh_token"].(string), clientID); res.StatusCode != http.StatusOK {
		t.Fatalf("/revoke: %d, want 200", res.StatusCode)
	}
	if list := e.b.unsaved.list(); len(list) != 0 {
		t.Fatalf("still held after the client revoked the grant: %v", list)
	}
	if err := e.b.RetryRevocations(t.Context()); err != nil || !slices.Equal(e.outcomes(t), []string{"failure", "success"}) {
		t.Fatalf("a pass with nothing held: %v, outcomes %v; want the client's own revocation recorded once", err, e.outcomes(t))
	}
}

// The failure record and the retry's success record both name the resource of the request that
// found the grant to be revoked.
func TestARetriedRevocationNamesItsRequestsResource(t *testing.T) {
	e := newEnv(t)
	e.offline(t)
	r := formRequest("/token", nil)
	e.st.Fail(errStoreDown, "RevokeGrant")
	e.b.revoke(r.WithContext(logging.WithResource(r.Context(), "files")), clientID, lastGrant(e.st), e.now, reasonRefreshReused)
	e.st.Fail(nil, "RevokeGrant")
	if err := e.b.RetryRevocations(t.Context()); err != nil {
		t.Fatal(err)
	}
	recs := e.auditEvents(t, "grant_revoked")
	if len(recs) != 2 {
		t.Fatalf("%d grant_revoked records, want the failure and then the success: %v", len(recs), recs)
	}
	for _, rec := range recs {
		wantFields(t, "grant_revoked", rec, map[string]any{"resource": "files"})
	}
}

// A request that revokes the grant while its retry is under way records the success, and the retry
// adds no second one.
func TestARevocationSavedDuringItsRetryIsRecordedOnce(t *testing.T) {
	e := newEnv(t)
	grantID, _ := e.reusedWhileDown(t)
	e.st.Fail(nil, "RevokeGrant")
	var once bool
	e.st.AfterCall("RevokeGrant", func(context.Context) {
		if !once {
			once = true
			e.b.revoke(formRequest("/token", nil), clientID, grantID, e.now, reasonRefreshReused)
		}
	})
	if err := e.b.RetryRevocations(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := e.outcomes(t); !once || !slices.Equal(got, []string{"failure", "success"}) {
		t.Fatalf("outcomes %v, want one success", got)
	}
}

// Every held grant stays denied here while the store is down, those a pass never reached included.
func TestAPassKeepsEveryHeldGrantDenied(t *testing.T) {
	e := newEnv(t)
	ids := []string{"g1", "g2"}
	e.st.Fail(errStoreDown, "RevokeGrant")
	for _, id := range ids {
		e.b.revoke(formRequest("/token", nil), clientID, id, e.now, reasonRefreshReused)
	}
	e.now = e.now.Add(store.GrantRevocationRetention + time.Minute) // longer than the deny list keeps its own entry
	if err := e.b.RetryRevocations(t.Context()); !errors.Is(err, errStoreDown) {
		t.Fatalf("the pass: %v, want the store's error", err)
	}
	if err := e.b.Deny().Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if denied, err := e.b.Deny().Denied(id, "", e.now); err != nil || !denied {
			t.Errorf("%s: denied %v, %v; want it denied", id, denied, err)
		}
	}
}

// A grant that is gone when its retry comes, as when another replica revoked it, is done: no longer
// held, and not recorded as revoked here.
func TestARetryOfAGrantThatIsGoneIsDoneWithoutASuccessRecord(t *testing.T) {
	e := newEnv(t)
	grantID, _ := e.reusedWhileDown(t)
	if err := e.st.Store.RevokeGrant(t.Context(), grantID, e.now); err != nil { // another replica's
		t.Fatal(err)
	}
	e.st.Fail(nil, "RevokeGrant")
	if err := e.b.RetryRevocations(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, list := e.outcomes(t), e.b.unsaved.list(); !slices.Equal(got, []string{"failure"}) || len(list) != 0 {
		t.Fatalf("outcomes %v, held %v; want the failure alone and nothing held", got, list)
	}
	if got := e.logRecords(t, "a revocation that failed before needs no retry: the grant is gone"); len(got) != 1 || got[0]["grant_id"] != grantID {
		t.Fatalf("log records %v, want one naming the grant", got)
	}
}

// A grant that is already gone when a request decides to revoke it, as when another replica was first,
// is no failed revocation: nothing is held for a retry.
func TestRevokingAGrantThatIsGoneIsNoFailure(t *testing.T) {
	e := newEnv(t)
	e.b.revoke(formRequest("/token", nil), clientID, "gone", e.now, reasonRefreshReused)
	if got, list := e.outcomes(t), e.b.unsaved.list(); slices.Contains(got, "failure") || len(list) != 0 {
		t.Fatalf("outcomes %v, held %v; want no failure and nothing held", got, list)
	}
}

// A pass stops at its first failure and puts that grant last, so the next pass starts with another.
func TestAFailedRetryGoesBehindTheOthers(t *testing.T) {
	e := newEnv(t)
	for _, id := range []string{"g1", "g2", "g3"} {
		e.b.unsaved.add(unsavedRevocation{grantID: id})
	}
	e.st.Fail(errStoreDown, "RevokeGrant")
	if err := e.b.RetryRevocations(t.Context()); !errors.Is(err, errStoreDown) {
		t.Fatalf("the pass: %v, want the store's error", err)
	}
	var order []string
	for _, u := range e.b.unsaved.list() {
		order = append(order, u.grantID)
	}
	if want := []string{"g2", "g3", "g1"}; !slices.Equal(order, want) {
		t.Fatalf("the next pass's order %v, want %v", order, want)
	}
}

// Past the bound a failed revocation is not held, and says so in the log; it still ends the grant's
// access tokens here and is recorded as failed.
func TestPastItsBoundAFailedRevocationIsLoggedAndRecordedButNotRetried(t *testing.T) {
	if maxUnsavedRevocations != 10000 { // the documented bound (security-posture)
		t.Fatalf("maxUnsavedRevocations = %d, want 10000", maxUnsavedRevocations)
	}
	e := newEnv(t)
	for i := range maxUnsavedRevocations {
		e.b.unsaved.pending = append(e.b.unsaved.pending, unsavedRevocation{grantID: "held-" + strconv.Itoa(i)})
	}
	grantID, held := e.reusedWhileDown(t)
	if n := len(e.b.unsaved.list()); n != maxUnsavedRevocations {
		t.Fatalf("%d held, want the bound", n)
	}
	e.oneAuditEvent(t, "grant_revoked", map[string]any{"outcome": "failure", "reason": reasonRefreshReused, "grant_id": grantID})
	if got := e.logRecords(t, "revoking a grant failed, and too many others wait for a retry; not trying this one again"); len(got) != 1 || got[0]["level"] != "ERROR" || got[0]["grant_id"] != grantID {
		t.Fatalf("log records %v, want one error naming the grant", got)
	}
	if e.valid(t, held["access_token"].(string)) {
		t.Fatal("the grant's access token still works here")
	}
}

// A pass over a store that hangs ends at one store call's bound, whatever waits behind the first.
func TestAPassOverAStoreThatHangsEndsAtOneBound(t *testing.T) {
	e := newEnv(t)
	synctest.Test(t, func(t *testing.T) {
		e.st.Hang("RevokeGrant")
		e.b.unsaved.add(unsavedRevocation{grantID: "g1"})
		e.b.unsaved.add(unsavedRevocation{grantID: "g2"})
		start := time.Now()
		err := e.b.RetryRevocations(t.Context())
		if took := time.Since(start); !errors.Is(err, context.DeadlineExceeded) || took != 5*time.Second {
			t.Fatalf("the pass: %v after %v, want the deadline after 5 s", err, took)
		}
	})
}

// failsGrant is a store that fails to revoke the grant id alone.
type failsGrant struct {
	store.Store
	id string
}

func (s failsGrant) RevokeGrant(ctx context.Context, id string, at time.Time) error {
	if id == s.id {
		return errStoreDown
	}
	return s.Store.RevokeGrant(ctx, id, at)
}

// The last try before the store closes saves what it can, going on past a failure, within one store
// call's bound in all, and logs how many revocations end with the process.
func TestTheLastTrySavesWhatItCanAndLogsWhatIsLost(t *testing.T) {
	const lost = "stopping with revocations the store never saved: 1; their grants still work on other replicas and after a restart"
	t.Run("the store is back", func(t *testing.T) {
		e := newEnv(t)
		grantID, _ := e.reusedWhileDown(t)
		e.st.Fail(nil, "RevokeGrant")
		e.b.LastRevocations(t.Context())
		if got := e.outcomes(t); !e.grantGone(t, grantID) || !slices.Equal(got, []string{"failure", "success"}) || len(e.logRecords(t, lost)) != 0 {
			t.Fatalf("grant gone %v, outcomes %v; want the grant revoked, recorded and nothing lost", e.grantGone(t, grantID), got)
		}
	})
	t.Run("one grant fails", func(t *testing.T) {
		e := newEnv(t)
		grantID, _ := e.reusedWhileDown(t)
		e.st.Fail(nil, "RevokeGrant")
		e.b.unsaved.pending = append([]unsavedRevocation{{grantID: "bad"}}, e.b.unsaved.pending...) // tried first
		e.b.cfg.Store = failsGrant{e.b.cfg.Store, "bad"}
		e.b.LastRevocations(t.Context())
		if !e.grantGone(t, grantID) || len(e.logRecords(t, lost)) != 1 {
			t.Fatalf("grant gone %v, logs %s; want the other grant revoked and one lost", e.grantGone(t, grantID), e.logs.String())
		}
	})
	t.Run("the store hangs", func(t *testing.T) {
		e := newEnv(t)
		synctest.Test(t, func(t *testing.T) {
			e.st.Hang("RevokeGrant")
			e.b.unsaved.add(unsavedRevocation{grantID: "g1"})
			e.b.unsaved.add(unsavedRevocation{grantID: "g2"})
			start := time.Now()
			e.b.LastRevocations(t.Context())
			if took := time.Since(start); took != 5*time.Second {
				t.Errorf("took %v, want one store call's bound, 5 s, for both", took)
			}
		})
		if got := e.logRecords(t, strings.Replace(lost, ": 1;", ": 2;", 1)); len(got) != 1 || got[0]["level"] != "ERROR" {
			t.Fatalf("log records %v, want one error", got)
		}
	})
	t.Run("the shutdown has less time left", func(t *testing.T) {
		e := newEnv(t)
		synctest.Test(t, func(t *testing.T) {
			e.st.Hang("RevokeGrant")
			e.b.unsaved.add(unsavedRevocation{grantID: "g1"})
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			start := time.Now()
			e.b.LastRevocations(ctx)
			if took := time.Since(start); took != time.Second {
				t.Errorf("took %v, want the caller's 1 s", took)
			}
		})
	})
	t.Run("nothing is held", func(t *testing.T) {
		e := newEnv(t)
		e.b.LastRevocations(t.Context())
		if got := e.logs.String(); strings.Contains(got, "stopping with revocations") {
			t.Fatalf("logged %s", got)
		}
	})
}

// A refresh of a grant that reached MaxRotationsPerGrant ends it as a reuse does: the client signs in
// again, its access tokens stop, and the audit says why (#1319).
func TestARefreshPastMaxRotationsEndsTheGrant(t *testing.T) {
	if MaxRotationsPerGrant != 50000 { // documented (ADR-0006, security-posture)
		t.Fatalf("MaxRotationsPerGrant = %d, want 50000", MaxRotationsPerGrant)
	}
	e := newEnv(t)
	body := e.offline(t)
	grantID := lastGrant(e.st)
	// Rotated in the store: as many refreshes would take minutes.
	rotated := func(n int) store.RefreshToken {
		return store.RefreshToken{Hash: sha256.Sum256(strconv.AppendInt(nil, int64(n), 10)), GrantID: grantID, ClientID: clientID, CreatedAt: e.now, IdleExpiresAt: e.now.Add(time.Hour)}
	}
	if err := e.st.Store.PutRefreshToken(t.Context(), rotated(0)); err != nil {
		t.Fatal(err)
	}
	for n := range MaxRotationsPerGrant - 1 {
		if err := e.st.Store.RotateRefreshToken(t.Context(), store.RotateRequest{Old: rotated(n).Hash, Next: rotated(n + 1), Now: e.now}); err != nil {
			t.Fatal(err)
		}
	}
	res, body := e.refresh(t, body["refresh_token"].(string), "")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("the last rotation below the limit: %d %v, want 200", res.StatusCode, body)
	}
	res, out := e.refresh(t, body["refresh_token"].(string), "")
	wantOAuthError(t, res, out, http.StatusBadRequest, "invalid_grant")
	if !e.grantGone(t, grantID) || e.valid(t, body["access_token"].(string)) {
		t.Fatal("the grant still works")
	}
	e.oneAuditEvent(t, "grant_revoked", map[string]any{"outcome": "success", "reason": "refresh token rotated too often; grant revoked", "client_id": clientID, "grant_id": grantID})
}
