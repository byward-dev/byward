//go:build linux

package stdio

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestBywardStaysUpInTheChartsMemoryWithClientsThatDoNotRead runs in a container with the Helm chart's
// memory limit (512 MiB), where the kernel kills what goes over: one user's processes write large answers
// to clients that do not read, over and over, and another user's calls must still be answered.
func TestBywardStaysUpInTheChartsMemoryWithClientsThatDoNotRead(t *testing.T) {
	limit, _ := os.ReadFile("/sys/fs/cgroup/memory.max")
	if strings.TrimSpace(string(limit)) != strconv.Itoa(512<<20) {
		t.Skip("needs a container with 512 MiB of memory")
	}
	size, _ := strconv.Atoi(os.Getenv("BYWARD_TEST_ANSWER"))
	if size == 0 {
		size = 60 << 20
	}
	for _, era := range writeEras {
		t.Run(era.name, func(t *testing.T) { measure(t, era, size, false) })
		t.Run(era.name+", a CR in each answer", func(t *testing.T) { measure(t, era, size, true) })
	}
}

func measure(t *testing.T, era writeEra, size int, cr bool) {
	b := era.new(t, nil)
	if m, _ := strconv.Atoi(os.Getenv("BYWARD_TEST_BACKLOG_MIB")); m > 0 {
		b.limit(m << 20)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var flood sync.WaitGroup
	defer flood.Wait()
	defer cancel()
	for range 8 {
		flood.Go(func() {
			for range 8 {
				one, leave := context.WithTimeout(ctx, 2*time.Second) // it reads nothing, and leaves
				body, headers := era.request(`1`, "large", "", fmt.Sprintf(`"answer":%d,"cr":%t`, size, cr))
				askQuietly(b, one, era, body, headers)
				leave()
			}
		})
	}
	bobs := ""
	if era.name == "legacy" {
		bobs = b.initialize(t, "bob")
	}
	peakCounted, peakRSS, peakAnon, slowest := 0, 0, 0, time.Duration(0)
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		start := time.Now()
		var res *http.Response
		if era.name == "modern" {
			body := modernBody(`2`, "echo", "", `"x":1`)
			res = b.do(t, context.Background(), http.MethodPost, "bob", "", body, modernHeaders(body)...)
		} else {
			res = b.post(t, "bob", bobs, `{"jsonrpc":"2.0","id":2,"method":"echo","params":{"x":1}}`)
		}
		if got := readEvents(t, res); len(got) != 1 || !strings.Contains(got[0], `"x":1`) {
			t.Fatalf("bob got %q", got)
		}
		slowest = max(slowest, time.Since(start))
		peakCounted = max(peakCounted, b.waiting())
		peakRSS, peakAnon = max(peakRSS, rss()), max(peakAnon, anon())
	}
	fmt.Printf("MEASURED %s cr=%t answer=%dMiB backlog=%dMiB counted_peak=%dMiB byward_rss_peak=%dMiB container_anon_peak=%dMiB stops=%d bob_slowest=%s\n",
		era.name, cr, size>>20, b.m.pool.backlog.max>>20, peakCounted>>20, peakRSS>>20, peakAnon>>20, len(b.log.with("stopping upstream process")), slowest.Round(time.Millisecond))
}

func rss() int {
	b, _ := os.ReadFile("/proc/self/statm")
	f := strings.Fields(string(b))
	if len(f) < 2 {
		return 0
	}
	n, _ := strconv.Atoi(f[1])
	return n * os.Getpagesize()
}

// anon is the container's memory that is no page cache: what the limit cannot reclaim.
func anon() (n int) {
	b, _ := os.ReadFile("/sys/fs/cgroup/memory.stat")
	_, _ = fmt.Sscanf(string(b), "anon %d", &n)
	return n
}

// askQuietly sends one request of alice's, in a new session in the legacy era, and reads nothing of its
// answer until ctx ends.
func askQuietly(b *bridgeHarness, ctx context.Context, era writeEra, body string, headers []string) {
	send := func(session, body string, header ...string) *http.Response {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.srv.URL, strings.NewReader(body))
		if err != nil {
			return nil
		}
		req.Header.Set("Accept", "application/json, text/event-stream")
		setHeaders(req.Header, "alice", session, header...)
		res, err := b.srv.Client().Do(req) //nolint:gosec // G704: the test's own server
		if err != nil {
			return nil
		}
		return res
	}
	session := ""
	if era.name == "legacy" {
		res := send("", initialize)
		if res == nil {
			return
		}
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
		session = res.Header.Get(sessionHeader)
	}
	if res := send(session, body, headers...); res != nil {
		<-ctx.Done()
		_ = res.Body.Close()
	}
}
