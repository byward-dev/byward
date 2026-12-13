package server

import (
	"fmt"
	"testing"
	"time"
)

// SPIKE (#907): ADR-0036 §14 and §17, a tools/list over N stdio upstreams, timed. The first list
// starts one process per upstream for the user (they start lazily) and opens a 2025-11-25 session
// with each; later lists find them running. Each list asks every upstream again (§20: fresh lists),
// in parallel. The times are logged (go test -v); the bound is only the list timeout's.
func TestATimedToolsListOverNStdioUpstreams(t *testing.T) {
	if testing.Short() {
		t.Skip("starts up to 8 processes")
	}
	for _, n := range []int{1, 4, 8} { // 8 is stdio-max-processes-per-user's default (§14)
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			var ups []map[string]any
			for i := range n {
				ups = append(ups, map[string]any{"name": fmt.Sprintf("s%d", i), "upstream-command": []string{"$STDIO", "-mcp"}})
			}
			e := severalServerWith(t, severalOptions{gateway: modernWeather, gatewayUpstreams: ups})
			s := e.openGateway()
			timed := func() time.Duration {
				start := time.Now()
				if got := len(s.toolNames()); got != 3*n {
					t.Fatalf("%d tools listed, want %d", got, 3*n)
				}
				return time.Since(start)
			}
			cold := timed()
			var warm []time.Duration
			for range 5 {
				warm = append(warm, timed())
			}
			t.Logf("N=%d: first list %v; later lists %v", n, cold.Round(time.Millisecond), warm)
			if cold > 10*time.Second {
				t.Errorf("the first list took %v, over the list timeout", cold)
			}
		})
	}
}
