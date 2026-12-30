package landlockhost

import (
	"errors"
	"slices"
	"testing"

	"github.com/byward-dev/byward/internal/testutil/recordtb"
)

func TestAHostWithoutLandlockSkipsTheTestAndOnCIFailsIt(t *testing.T) {
	missing := errors.New("no Landlock")
	for _, c := range []struct {
		name, ci string
		err      error
		want     []string
	}{
		{"with Landlock", "", nil, nil},
		{"with Landlock on CI", "true", nil, nil},
		{"without Landlock", "", missing, []string{"skipped: Landlock is unavailable here: no Landlock"}},
		{"without Landlock on CI", "true", missing, []string{"Landlock is unavailable on this CI runner (no Landlock); this test needs it"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("CI", c.ci)
			rep := recordtb.Run(t, func(tb testing.TB) { Require(tb, c.err) })
			if !slices.Equal(rep.Fatals, c.want) || len(rep.Errors) != 0 {
				t.Errorf("reported %+v, want fatals %q", rep, c.want)
			}
		})
	}
}
