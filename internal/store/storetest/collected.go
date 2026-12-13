package storetest

import (
	"slices"
	"testing"
)

// collectedBy names, for each table of the SQL adapters with an expiry column that is not a Spent
// record, the case of Run that fails when Collect stops dropping the table's expired rows. Spent
// records are CollectDropsExpiredSpent's.
var collectedBy = map[string]string{
	"grants":         "CollectRemovesExpiredRowsOnly",
	"codes":          "CollectRemovesExpiredRowsOnly",
	"refresh_tokens": "CollectRemovesExpiredRowsOnly",
	"clients":        "CollectRemovesExpiredClientsAndClientsUnusedForTheirFirstDay",
	"consents":       "CollectRemovesExpiredConsentsAndAnExpiredGrantForgetsNothing",
}

// CheckCollected checks that expiring, the tables of an SQL adapter's migrated schema with a column
// whose name ends in expires_at, are exactly the tables a test pins Collect to drop: a Spent record,
// or a table collectedBy names a case of Run for. So a new expiring table fails it until a test shows
// Collect drops its expired rows, and the table cannot grow without bound unnoticed.
func CheckCollected(t *testing.T, expiring []string) {
	t.Helper()
	inRun := map[string]bool{}
	for _, c := range cases {
		inRun[c.name] = true
	}
	pinnedBy := map[string]string{}
	for table, name := range collectedBy {
		if !inRun[name] {
			t.Errorf("collectedBy[%q] = %q, which is no case of Run", table, name)
		}
		pinnedBy[table] = name
	}
	for _, r := range spentRecords {
		pinnedBy[string(r.kind)] = "CollectDropsExpiredSpent"
	}
	for _, table := range expiring {
		if _, ok := pinnedBy[table]; !ok {
			t.Errorf("table %s has an expiry column, but no test shows Collect drops its expired rows: "+
				"add it to storetest's Spent records or to collectedBy", table)
		}
	}
	for table, by := range pinnedBy {
		if !slices.Contains(expiring, table) {
			t.Errorf("%s is said to pin Collect for table %s, which has no expiry column in this schema", by, table)
		}
	}
}
