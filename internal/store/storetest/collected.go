package storetest

import (
	"slices"
	"testing"
)

// collectedBy names, for each table of the SQL adapters that is not a Spent record but whose rows
// Collect drops once they expire or age out, the case of Run that fails when Collect stops dropping
// them. Spent records are CollectDropsExpiredSpent's.
var collectedBy = map[string]string{
	"grants":         "CollectRemovesExpiredRowsOnly",
	"codes":          "CollectRemovesExpiredRowsOnly",
	"refresh_tokens": "CollectRemovesExpiredRowsOnly",
	"revocations":    "CollectRemovesOldRevocations",
	"clients":        "CollectRemovesExpiredClientsAndClientsUnusedForTheirFirstDay",
	"consents":       "CollectRemovesExpiredConsentsAndAnExpiredGrantForgetsNothing",
	"gateway_events": "CollectDropsOldEventsAndNumbersNeverGoBack",
}

// relayCollectedBy is collectedBy for the tables of a store with a Relay, each with its case of
// RunRelay.
var relayCollectedBy = map[string]string{
	"gateway_relay": "NothingExpiredIsGivenAndCollectDeletesOnlyExpiredRounds",
}

// bounded names the tables Collect leaves alone, each with why it cannot grow without bound.
var bounded = map[string]string{
	"meta":           "one row per store-wide value, such as the epoch, and PostgreSQL's heartbeats, which Collect drops after 7 days (CollectDropsOnlyOldHeartbeats)",
	"schema_version": "PostgreSQL's one row naming the schema version",
}

// CheckCollected checks that tables, every table of an SQL adapter's migrated schema, are each a
// Spent record, a table collectedBy names a case of Run for (or, with relay, relayCollectedBy one of
// RunRelay for), one of swept, or bounded; and that every Spent record, such table and swept table
// is in the schema. swept are the adapter's own
// tables that another sweep than Collect empties, each pinned by the adapter's own test of that sweep.
// So a new table fails it until a test shows its old rows are removed, or it is named bounded with a
// reason, and no table grows without bound unnoticed.
func CheckCollected(t *testing.T, tables []string, relay bool, swept ...string) {
	t.Helper()
	inRun := map[string]bool{}
	for _, c := range runCases {
		inRun[c.name] = true
	}
	pinnedBy := map[string]string{}
	for table, name := range collectedBy {
		if !inRun[name] {
			t.Errorf("collectedBy[%q] = %q, which is no case of Run", table, name)
		}
		pinnedBy[table] = name
	}
	if relay {
		inRelay := map[string]bool{}
		for _, c := range relayCases {
			inRelay[c.name] = true
		}
		for table, name := range relayCollectedBy {
			if !inRelay[name] {
				t.Errorf("relayCollectedBy[%q] = %q, which is no case of RunRelay", table, name)
			}
			pinnedBy[table] = name
		}
	}
	for _, r := range spentRecords {
		pinnedBy[string(r.kind)] = "CollectDropsExpiredSpent"
	}
	for _, table := range swept {
		pinnedBy[table] = "the adapter's own sweep test"
	}
	for _, table := range tables {
		if _, ok := pinnedBy[table]; !ok && bounded[table] == "" {
			t.Errorf("table %s has no test showing Collect drops its old rows: add it to storetest's "+
				"Spent records or collectedBy, to the adapter's swept tables, or to bounded with why it cannot grow "+
				"without bound", table)
		}
	}
	for table, by := range pinnedBy {
		if !slices.Contains(tables, table) {
			t.Errorf("%s is said to pin Collect for table %s, which is not in this schema", by, table)
		}
	}
}
