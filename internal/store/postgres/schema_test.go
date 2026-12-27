package postgres

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEverySchemaVersionHasAFixture(t *testing.T) {
	for v := 1; v <= schemaVersion(); v++ {
		if _, err := os.Stat(fixturePath(v)); err != nil {
			t.Errorf("schema v%d has no fixture %s: add one when releasing a schema version", v, fixturePath(v))
		}
	}
}

func fixturePath(v int) string { return filepath.Join("testdata", "schema", fmt.Sprintf("v%d.sql", v)) }

// v9 adds grants.redeemed, which only v0.10 writes: a v0.9 replica redeeming a code that a v0.10
// replica's callback stored extends the grant and leaves it unredeemed, where 20 sign-ins its user
// starts end it (#1179). So the upgrade guide's v0.10 note forbids a rolling upgrade on PostgreSQL;
// the database tutorial points to it.
func TestTheUpgradeGuideStopsEveryV09ReplicaBeforeV010OnPostgreSQL(t *testing.T) {
	docs := os.DirFS(filepath.Join("..", "..", "..", "docs", "how-to"))
	for doc, want := range map[string]string{
		"upgrade.md":  "With PostgreSQL, stop every v0.9 replica before the first v0.10 replica starts: no rolling upgrade to v0.10.",
		"postgres.md": "v0.10 needs every v0.9 replica stopped before its first replica starts.",
	} {
		b, err := fs.ReadFile(docs, doc)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(strings.Join(strings.Fields(strings.ReplaceAll(string(b), "**", "")), " "), want) {
			t.Errorf("%s does not say %q", doc, want)
		}
	}
}
