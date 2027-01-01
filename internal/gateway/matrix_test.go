package gateway

import (
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/testutil/gosource"
)

// lifecycleMatrix says, for each kind of work a gateway resource does, how it ends in each way it can.
// A cell is the tests that show it ("TestA, TestB"), or one of:
//
//   - "n/a: " and why it cannot happen;
//   - "shared: " and the column whose code the gateway runs for this one too, with no difference;
//   - "gap: " and the issue of a cell that is wrong today;
//   - "later: " and the pull request that adds its test.
//
// What an HTTP or a stdio upstream's own transport does is in TestTheRelayLifecycleMatrix and
// TestTheStdioBridgeLifecycleMatrix, not repeated here.
var lifecycleMatrix = []struct {
	work    string
	columns []string
	endings map[string][]string // a cell for each column
}{
	{"a call at its upstream, unanswered", []string{"2025-11-25", "2026-07-28", "stdio"}, map[string][]string{
		"completes": {
			"TestALegacyUpstreamIsListedAndCalledInASessionOfTheCallersOwn",
			"TestACallReachesOnlyItsOwnUpstreamWithItsOwnNameAndHeadersTheCoreSets",
			"TestAGatewayStdioUpstreamReachesOnlyItsOwnSecretsAndDownstreamToken",
		},
		"client gone": {
			"TestACallItsCallerGaveUpOnIsCancelledAtTheUpstream, TestACallAtALegacyUpstreamEndsWithItsRequest",
			"TestACallEndedBeforeItsUpstreamAnswersIsNotAuditedAsItsUpstreamsFailure",
			"TestACallAtALegacyUpstreamEndsWithItsRequest",
		},
		"shutdown": {
			"TestACallAtALegacyUpstreamEndsWithItsRequest",
			"TestACallEndedBeforeItsUpstreamAnswersIsNotAuditedAsItsUpstreamsFailure",
			"TestACallAtALegacyUpstreamEndsWithItsRequest",
		},
		"upstream silent": { // byward answers for it: the core only sees that answer
			"TestACallBywardAnswersForItsUpstreamIsToldToFailedWithWhy",
			"TestAGatewayCallBywardAnswersForItsUpstreamIsAuditedAsAFailureWithWhy",
			"TestTheBridgeMarksTheAnswersItWritesForASilentOrExitedProcessAsBywards",
		},
		"upstream gone": {
			"TestACallBywardAnswersForItsUpstreamIsToldToFailedWithWhy, TestACallALegacyUpstreamFailsIsUnavailableAndSentOnce",
			"TestADeadUpstreamIsLeftOutOfTheListAndItsCallsGetAProxyAnswer",
			"TestAGatewayCallBywardAnswersForItsUpstreamIsAuditedAsAFailureWithWhy",
		},
		"upstream answers HTTP 400 or 404 with an error": {
			"TestACallALegacyUpstreamFailsIsUnavailableAndSentOnce, TestA404ReopensTheSessionOnceNeverInALoop",
			"TestAnUpstreamsErrorWithItsHTTPStatusReachesTheClient, TestAnyOtherHTTPErrorIsTheUpstreamBeingUnavailable",
			"TestAnUpstreamsErrorWithItsHTTPStatusReachesTheClient",
		},
		"token expired or revoked": {
			"TestACallAtItsUpstreamOutlivesItsCallersToken",
			"TestACallAtItsUpstreamOutlivesItsCallersToken",
			"TestACallAtItsUpstreamOutlivesItsCallersToken",
		},
	}},
	{"a call parked on its upstream's elicitation", []string{"2025-11-25", "stdio"}, map[string][]string{ // a 2026-07-28 upstream's holds nothing here
		"answered": {
			"TestACallParksOnTheUpstreamsElicitationAndTheClientsAnswersResumeIt",
			"TestACallParkedOnAStdioUpstreamHoldsItsProcessUntilItEnds",
		},
		"client gone, so its park time passes": {"TestAParkedCallEndsPastItsParkTimeOrAtClose", "TestAParkedCallEndsPastItsParkTimeOrAtClose"},
		"shutdown":                             {"TestAParkedCallEndsPastItsParkTimeOrAtClose", "TestAParkedCallEndsPastItsParkTimeOrAtClose"},
		"upstream gone":                        {"TestAParkedCallWhoseAnswerTheUpstreamRefusesEnds", "TestACallWhoseProcessExitsWhileItIsParkedIsAuditedAsExited"},
		"token expired or revoked":             {"TestAParkedCallOutlivesTheTokensOfItsRequests", "TestAParkedCallOutlivesTheTokensOfItsRequests"},
		"tool permissions withdrawn":           {"TestAResumeIsDecidedAgainByTheToolPermissions, TestAResumeWithdrawnAtAnotherReplicaEndsTheCallWhereItIsHeld", "shared: 2025-11-25"},
	}},
	{"a resumed call", []string{"2025-11-25, where it is held", "stdio", "2025-11-25, through another replica"}, map[string][]string{
		"completes": {
			"TestACallParksOnTheUpstreamsElicitationAndTheClientsAnswersResumeIt",
			"TestACallParkedOnAStdioUpstreamHoldsItsProcessUntilItEnds",
			"TestAnAnswerAtAnotherReplicaResumesTheCallWhereItIsHeld",
		},
		"client gone": {
			"TestAResumedCallItsClientGivesUpOnIsCancelled, TestACallAtALegacyUpstreamEndsWithItsRequest",
			"TestACallAtALegacyUpstreamEndsWithItsRequest",
			"TestACallWhoseRelayingReplicaLosesItsRequestIsCancelledWhereItIsHeld, TestAnAnswerGivenUpBeforeItIsTakenReachesNoUpstream",
		},
		"shutdown": {
			"TestACallAtALegacyUpstreamEndsWithItsRequest",
			"TestACallAtALegacyUpstreamEndsWithItsRequest",
			"TestACallWhoseRelayingReplicaLosesItsRequestIsCancelledWhereItIsHeld",
		},
		"token expired or revoked": {
			"TestAParkedCallOutlivesTheTokensOfItsRequests",
			"TestAParkedCallOutlivesTheTokensOfItsRequests",
			"TestAParkedCallOutlivesTheTokensOfItsRequests",
		},
		"upstream silent to its answer": {
			"TestAParkedCallWhoseAnswerTheUpstreamRefusesEnds",
			"shared: 2025-11-25, where it is held",
			"TestAParkedCallWhoseAnswerTheUpstreamRefusesEnds",
		},
		"upstream silent after it": {
			"n/a: its answer has started, which no bound of byward's cuts (docs/how-to/postgres.md)",
			"n/a: its answer has started, which no bound of byward's cuts (TestAnAnswerThatStartsInTimeIsNotCutByTheRequestTimeout)",
			"TestAnAnswerTakenWhoseOutcomeNeverComesEndsAParkTimeAfterItsRound, TestACallAnsweredAtAnotherReplicaWhoseUpstreamIsSilentEndsWhereItIsHeld",
		},
		"upstream gone": {
			"TestAResumedCallWhoseUpstreamThenFailsIsUnavailable",
			"TestAResumedCallWhoseProcessExitedIsToldToFailedAsExited, TestACallWhoseProcessExitsWhileItIsParkedIsAuditedAsExited",
			"TestACallAnsweredAtAnotherReplicaThatFailsIsReportedAsFailedThere",
		},
		"the replica holding it gone": {
			"n/a: its client's request ends with it",
			"n/a: its client's request ends with it",
			"TestAnAnswerTheReplicaHoldingItsCallNeverTakesIsTakenBack, TestACallWhoseAnswerWasTakenBackIsCancelledOnceItsReplicaGoesOn, TestAnAnswerTakenWhoseOutcomeNeverComesEndsAParkTimeAfterItsRound, TestACallAnsweredAtAnotherReplicaEndsAsTheReplicaHoldingItShutsDown, TestARelayedCallIsCancelledBeforeItsSessionEndsAtShutdown",
		},
	}},
	// A stdio upstream's session is never sealed (TestAStdioUpstreamsSessionIsNeverSealed), so none of its calls waits like this.
	{"a call waiting on an elicitation passed on to its 2025-11-25 client", []string{"2025-11-25"}, map[string][]string{
		"answered":                 {"TestAnElicitationReachesTheClientsStreamAndItsAnswerTheUpstreamAtAnyReplica"},
		"client gone":              {"TestACallWaitingOnAnElicitationItPassedOnEndsWithItsRequest"},
		"shutdown":                 {"TestACallWaitingOnAnElicitationItPassedOnEndsWithItsRequest"},
		"token expired or revoked": {"TestACallWaitingOnAnElicitationItPassedOnOutlivesItsCallersToken"},
	}},
	{"a client's own stream", []string{"2025-11-25 GET", "2026-07-28 listen"}, map[string][]string{
		"client gone":   {"TestAStreamEndsWithItsClientOrAtShutdown", "TestAListenItsClientClosesEndsItsSubscription"},
		"shutdown":      {"TestAStreamEndsWithItsClientOrAtShutdown", "TestAListenBywardEndsGetsItsCompletionResult"},
		"token expired": {"TestAStreamEndsWhenItsCallersTokenExpires", "TestAListenBywardEndsGetsItsCompletionResult"},
		"token revoked": {"TestAStreamEndsOnceItsCallersTokenIsRevoked", "TestAListenBywardEndsGetsItsCompletionResult"},
	}},
	{"byward's own stream at an upstream", []string{"2025-11-25 GET", "2026-07-28 listen"}, map[string][]string{ // a stdio upstream has none
		"client gone, so nothing needs it": {"TestAListenerEndsWithItsSessionOrItsCallersToken", "TestACallerHoldsOneUpstreamListenWhileItsStreamsAreOpen"},
		"upstream ends or fails it": {
			"TestAListenerBacksOffBetweenFailedGets",
			"TestAnUpstreamListenThatEndsIsOpenedAgain, TestAnUpstreamListenThatFailsOrCompletesIsAskedAgain",
		},
		"upstream refuses it":               {"TestAnUpstreamWithoutAGetStreamIsAskedOnce", "TestAnUpstreamThatRefusedAListenIsAskedAgainAfterEraFor"},
		"byward answers":                    {"TestAListenerWhoseGetBywardRefusedOnceHearsALaterChange", "TestATokenBywardRefusesIsNotTriedAtEachBackoffStep"},
		"token expired":                     {"TestAListenerEndsWhenItsCallersTokenIsRefusedNotAtItsExpiry", "TestNoUpstreamListenIsOpenPastItsCallersTokenExpiry"},
		"token revoked":                     {"TestAnOpenGETEndsOnceItsCallerIsRevoked, TestAListenerOpensNoGetForARevokedCaller", "TestNoUpstreamListenIsOpenForARevokedCaller"},
		"deny list unreadable for a moment": {"TestAGETEndedByADenyListUnreadableForAMomentIsOpenedAgain", "TestAnUpstreamListenComesBackAfterADenyListBlip"},
		"shutdown":                          {"TestCloseEndsTheListeners", "TestCloseEndsTheUpstreamListens"},
	}},
	{"a session at a 2025-11-25 upstream", []string{"HTTP"}, map[string][]string{ // a stdio upstream's runs the same code
		"client gone while it opens":         {"TestASessionWhoseOpeningItsCallerGaveUpOnIsEnded"},
		"upstream silent":                    {"TestAHangingUpstreamDelaysInitializeByListTimeoutAndIsLeftOut"},
		"upstream ends it":                   {"TestA404ReopensTheSessionOnceNeverInALoop"},
		"byward answers":                     {"TestAnInitializeBywardAnsweredItselfIsNoRefusal"},
		"idle":                               {"TestIdleAndEvictedSessionsGetADelete"},
		"idle, its token expired or revoked": {"TestASessionWhoseCallersTokenEndedIsStillEndedOnceIdle"},
		"shutdown":                           {"TestCloseEndsEverySessionWithItsCallersIdentity, TestNoSessionOpensOnceCloseBegan"},
	}},
	{"a list", []string{"the client's", "a retry in the background"}, map[string][]string{ // the same code for every upstream
		"client gone":              {"TestAListItsClientGaveUpOnLeavesNoUpstreamDown", "n/a: no client waits for it"},
		"shutdown":                 {"TestAListItsClientGaveUpOnLeavesNoUpstreamDown", "TestARetryAtItsUpstreamIsBounded, TestRetriesStop"},
		"upstream silent or gone":  {"TestEachFailedListLeavesItsUpstreamOutWithItsReason", "TestARetryAtItsUpstreamIsBounded, TestRetriesStop"},
		"byward answers":           {"TestOnlyBywardsOwnCapLeavesAnUpstreamOutAsBusy", "TestARetryAtItsUpstreamIsBounded"},
		"token expired or revoked": {"n/a: it ends within ListTimeout, checked as it began", "TestRetriesStop"},
	}},
}

// Every kind of work in the matrix says what happens when its client leaves, at shutdown and when its
// caller's token ends, each row has a cell for every column, and every test a cell names exists, so a
// renamed or deleted test cannot leave its cell pointing at nothing (#1364). Another ending, or another
// kind of work, is in the table only once someone adds it.
func TestTheGatewayLifecycleMatrix(t *testing.T) {
	defined := definedTests(t, "..")
	for _, m := range lifecycleMatrix {
		for _, always := range []string{"client gone", "shutdown", "token"} {
			if !slices.ContainsFunc(slices.Collect(maps.Keys(m.endings)), func(ending string) bool { return strings.Contains(ending, always) }) {
				t.Errorf("%s: no row for %q", m.work, always)
			}
		}
		for ending, cells := range m.endings {
			if len(cells) != len(m.columns) {
				t.Errorf("%s, %s: %d cells, want one for each of %v", m.work, ending, len(cells), m.columns)
				continue
			}
			for i, cell := range cells {
				if fault := cellFault(cell, defined); fault != "" {
					t.Errorf("%s, %s, %s: %s", m.work, ending, m.columns[i], fault)
				}
			}
		}
	}
}

var (
	testFunc  = regexp.MustCompile(`(?m)^func (Test[A-Z0-9_]\w*)\(`)
	untested  = regexp.MustCompile(`^(n/a: \S|shared: \S|(gap|later): #[0-9]+)`)
	testNames = regexp.MustCompile(`^Test\w+(, Test\w+)*$`)
	testName  = regexp.MustCompile(`\bTest[A-Z0-9_]\w*`)
)

// definedTests are the names of the tests under root.
func definedTests(t *testing.T, root string) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, rel := range gosource.TestTree(t, root) {
		src, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel))) //nolint:gosec // G304: a file of the tree TestTree listed
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range testFunc.FindAllSubmatch(src, -1) {
			out[string(m[1])] = true
		}
	}
	return out
}

// cellFault is what is wrong with cell, "" when nothing is.
func cellFault(cell string, defined map[string]bool) string {
	if !untested.MatchString(cell) && !testNames.MatchString(cell) {
		return "want test names, or n/a, shared, gap or later with its reason; got " + `"` + cell + `"`
	}
	for _, name := range testName.FindAllString(cell, -1) { // in a reason too
		if !defined[name] {
			return "no _test.go under internal/ defines " + name
		}
	}
	return ""
}

// The matrix's own check fails for a test that is gone, a blank cell, and an exception with no reason.
func TestALifecycleCellNamesATestThatExistsOrSaysWhyNot(t *testing.T) {
	defined := map[string]bool{"TestA": true, "TestB": true}
	for cell, ok := range map[string]bool{
		"TestA": true, "TestA, TestB": true, "n/a: why": true, "gap: #1, why": true, "later: #2": true, "shared: HTTP": true, "n/a: as TestB shows": true,
		"": false, "TestGone": false, "TestA, TestGone": false, "n/a: ": false, "gap: why": false, "shared: ": false, "n/a: as TestGone shows": false, "later": false, "somewhere": false,
	} {
		if fault := cellFault(cell, defined); (fault == "") != ok {
			t.Errorf("%q: fault %q, want one: %t", cell, fault, !ok)
		}
	}
}
