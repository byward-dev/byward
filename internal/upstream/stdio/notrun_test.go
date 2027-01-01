//go:build linux || darwin

package stdio

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/upstream/answer"
)

// A 2026-07-28 request is marked as not run when no process could be had for it or its process never
// answered the era probe, which goes before it; not when its process exited with it, or it could not be
// written to the process (#1373).
func TestARequestIsMarkedNotRunOnlyWhenItsProcessNeverGotIt(t *testing.T) {
	for _, c := range []struct {
		name, method string
		flags        []string
		removed      bool // its command is gone once byward has started
		deaf         bool // its process was probed and then closed its stdin
		status       int
		notRun       bool
	}{
		{"the process does not start", "echo", []string{"-modern"}, true, false, http.StatusBadGateway, true},
		{"the process exits on the probe", "echo", []string{"-exitondiscover", "-modern"}, false, false, http.StatusBadGateway, true},
		{"the process exits with the request", "crash", []string{"-modern"}, false, false, http.StatusOK, false},
		{"the process takes no more requests", "echo", []string{"-modern"}, false, true, http.StatusBadGateway, false}, // byward can't tell how much of it arrived
	} {
		t.Run(c.name, func(t *testing.T) {
			own := filepath.Join(t.TempDir(), "upstream")
			if err := os.Symlink(fakeBin, own); err != nil {
				t.Fatal(err)
			}
			b := newBridge(t, func(cfg *Config) { cfg.Command = append([]string{own}, c.flags...) })
			if c.removed {
				if err := os.Remove(own); err != nil {
					t.Fatal(err)
				}
			}
			if c.deaf { // as in TestAModernMessageThatCannotReachItsProcessWhileItsRequestIsLiveIsLoggedAsAFailureAndAnswered502
				w := httptest.NewRecorder()
				if b.bridge.ServeHTTP(w, b.modernRequest(t.Context(), modernBody(`1`, "closestdin", "", ""))); !strings.Contains(w.Body.String(), `"closed"`) {
					t.Fatalf("closestdin answered %d %s", w.Code, w.Body)
				}
			}
			ctx, notRun := answer.WatchNotRun(t.Context())
			w := httptest.NewRecorder()
			b.bridge.ServeHTTP(w, b.modernRequest(ctx, modernBody(`1`, c.method, "", "")))
			if w.Code != c.status || notRun() != c.notRun {
				t.Errorf("answered %d %s, marked as not run: %v; want %d, %v", w.Code, w.Body, notRun(), c.status, c.notRun)
			}
		})
	}
}
