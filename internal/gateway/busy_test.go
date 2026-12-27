package gateway

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/upstream/answer"
)

// Only byward's own cap, through answer.Busy, leaves an upstream out as busy (#1053). An upstream
// that answers the same 503 with Retry-After itself is unavailable: the reason never comes from what
// the upstream sends.
func TestOnlyBywardsOwnCapLeavesAnUpstreamOutAsBusy(t *testing.T) {
	for name, c := range map[string]struct {
		refuse func(w http.ResponseWriter, r *http.Request)
		want   string
	}{
		"byward's cap refused it": {func(w http.ResponseWriter, r *http.Request) { answer.Busy(w, r, "1") }, "a: " + OmittedBusy},
		"the upstream's own 503": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "upstream busy", http.StatusServiceUnavailable)
		}, "a: " + OmittedUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			g, ev := newGateway(t, time.Now)
			setUpstreams(g, Upstream{Name: "a", Handler: http.HandlerFunc(c.refuse)})
			post(g, "tools/list", "", time.Time{})
			ev.mu.Lock()
			defer ev.mu.Unlock()
			if !slices.Equal(ev.omitted, []string{c.want}) {
				t.Fatalf("omitted %v, want %s", ev.omitted, c.want)
			}
		})
	}
}
