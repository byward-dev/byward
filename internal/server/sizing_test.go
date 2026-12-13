//go:build load

package server

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/metrics"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/denylist"
	"github.com/byward-dev/byward/internal/store"
)

// The sizing run (#906): the CPU and memory one replica spends, for docs/how-to/size-replicas.md.
// It reuses the load test's harness (load_test.go): the same upstream, the proxy wired as in
// production, the same request mix. Everything runs in this process, so every figure is a
// difference: the proxied side minus the direct side at the same rate, which leaves what the proxy
// itself spends. mise run sizing runs it; nothing runs it in CI.
var (
	sizingRates     = flag.String("sizing.rates", "250,500,1000", "MCP request rates, per second, each measured in turn")
	sizingPairs     = flag.Int("sizing.pairs", 3, "measured round pairs per rate (direct and through the proxy)")
	sizingDuration  = flag.Duration("sizing.duration", 10*time.Second, "length of one round")
	sizingStdioRate = flag.Int("sizing.stdio-rate", 250, "MCP request rate, per second, through the stdio upstream")
	sizingRefreshes = flag.Int("sizing.refreshes", 2000, "refresh grants measured, one after another")
	sizingOut       = flag.String("sizing.out", "../../build/sizing/results.json", "where the results are written")
)

// The deny list the rebuild is measured on: as BenchmarkDenied's large list, 10,000 revoked grants
// and 1,000 subject cut-offs, all within the retention window.
const (
	sizingRevokedGrants   = 10000
	sizingRevokedSubjects = 1000
	sizingRebuilds        = 20
	sizingRebuildEvery    = 5 * time.Second // syncInterval in internal/denylist/denylist.go
)

type sizingResult struct {
	Commit  string        `json:"commit,omitempty"`
	Go      string        `json:"go"`
	OS      string        `json:"os"`
	CPUs    int           `json:"cpus"`
	Users   int           `json:"users"`
	IdleMem int64         `json:"idle_memory_bytes"`
	Rates   []sizingRate  `json:"rates"`
	Stdio   sizingStdio   `json:"stdio"`
	Refresh sizingRefresh `json:"refresh"`
	Rebuild sizingRebuild `json:"deny_list_rebuild"`
}

// sizingRate is one MCP request rate: the medians over its round pairs.
type sizingRate struct {
	Rate           int           `json:"rate_per_second"`
	CPUPerRequest  time.Duration `json:"proxy_cpu_per_request_ns"`
	Cores          float64       `json:"proxy_cores"`
	PerCore        float64       `json:"requests_per_second_per_core"`
	ExtraMem       int64         `json:"proxy_peak_memory_bytes"`
	ProxyP50       time.Duration `json:"proxied_p50_ns"`
	ProxyP99       time.Duration `json:"proxied_p99_ns"`
	DirectP99      time.Duration `json:"direct_p99_ns"`
	MeasuredPairs  int           `json:"pairs"`
	RequestsPerSet int           `json:"requests_per_round"`
}

// sizingStdio is the proxy in front of the fake stdio upstream, one process per user's session.
type sizingStdio struct {
	Processes     int        `json:"processes"`
	MemPerProcess int64      `json:"proxy_memory_per_process_bytes"`
	UpstreamRSS   int64      `json:"fake_upstream_rss_per_process_bytes"`
	Rate          sizingRate `json:"rate"`
}

type sizingRefresh struct {
	Count         int           `json:"count"`
	CPUPerRefresh time.Duration `json:"cpu_per_refresh_ns"`
	P50           time.Duration `json:"p50_ns"`
	P99           time.Duration `json:"p99_ns"`
}

type sizingRebuild struct {
	Revocations int           `json:"revocations"`
	CPU         time.Duration `json:"cpu_per_rebuild_ns"`
	Wall        time.Duration `json:"wall_per_rebuild_ns"`
	Every       time.Duration `json:"every_ns"`
}

func TestSizingCPUAndMemory(t *testing.T) {
	rates, err := parseRates(*sizingRates)
	if err != nil {
		t.Fatal(err)
	}
	res := sizingResult{Commit: os.Getenv("GITHUB_SHA"), Go: runtime.Version(), OS: runtime.GOOS + "/" + runtime.GOARCH, CPUs: runtime.NumCPU(), Users: loadUsers}

	up := httptest.NewServer(loadUpstream())
	t.Cleanup(up.Close)
	runtime.GC()
	before := goMemory()
	proxy, tokens := loadProxy(t, up.URL, 0)
	direct := &loadSide{name: "direct", base: up.URL, client: loadClient()}
	via := &loadSide{name: "proxy", base: proxy.URL, host: "mcp.example.com", client: loadClient(), tokens: tokens}
	via.openSessions(t)
	runtime.GC()
	res.IdleMem = goMemory() - before
	direct.openSessions(t)

	for _, rate := range rates {
		r := sizeRate(t, direct, via, rate, *sizingPairs, *sizingDuration)
		res.Rates = append(res.Rates, r)
		t.Logf("%d req/s: proxy %s CPU a request (%.0f req/s a core), %.2f cores, +%d KiB peak, proxied p50 %s p99 %s",
			rate, r.CPUPerRequest, r.PerCore, r.Cores, r.ExtraMem>>10, r.ProxyP50, r.ProxyP99)
	}
	res.Stdio = sizeStdio(t, direct, *sizingStdioRate, *sizingPairs, *sizingDuration)
	t.Logf("stdio: %d processes, %d KiB of the proxy's memory each (the fake upstream: %d KiB resident each); %d req/s: %s of the proxy's CPU a request, proxied p50 %s p99 %s",
		res.Stdio.Processes, res.Stdio.MemPerProcess>>10, res.Stdio.UpstreamRSS>>10, res.Stdio.Rate.Rate, res.Stdio.Rate.CPUPerRequest, res.Stdio.Rate.ProxyP50, res.Stdio.Rate.ProxyP99)
	res.Refresh = sizeRefresh(t, *sizingRefreshes)
	t.Logf("refresh: %s CPU each, p50 %s p99 %s (%d, one after another)", res.Refresh.CPUPerRefresh, res.Refresh.P50, res.Refresh.P99, res.Refresh.Count)
	res.Rebuild = sizeRebuild(t)
	t.Logf("deny-list rebuild of %d revocations: %s CPU, %s wall, every %s", res.Rebuild.Revocations, res.Rebuild.CPU, res.Rebuild.Wall, res.Rebuild.Every)
	t.Logf("idle: %d KiB with %d users and their MCP sessions", res.IdleMem>>10, loadUsers)
	res.write(t, *sizingOut)
}

func parseRates(s string) ([]int, error) {
	var out []int
	for f := range strings.SplitSeq(s, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(f))
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("-sizing.rates: %q is not a positive rate", f)
		}
		out = append(out, n)
	}
	return out, nil
}

// sizeRate measures pairs round pairs at rate after a discarded warm-up pair, alternating which side
// goes first, and returns the medians of the proxy's share: the proxied round's CPU and peak memory
// minus the direct round's.
func sizeRate(t *testing.T, direct, via *loadSide, rate, pairs int, d time.Duration) sizingRate {
	t.Helper()
	type pair struct{ cpu, mem, p50, p99, dp99 time.Duration }
	var got []pair
	n := 0
	for i := range pairs + 1 {
		first, second := direct, via
		if i%2 == 1 {
			first, second = via, direct
		}
		a := measureRound(t, first, rate, d)
		b := measureRound(t, second, rate, d)
		if i == 0 {
			continue // warm-up
		}
		ds, ps := a, b
		if first == via {
			ds, ps = b, a
		}
		n = ps.stats.Requests
		got = append(got, pair{cpu: ps.cpu - ds.cpu, mem: time.Duration(ps.peak - ds.peak), p50: ps.stats.P50, p99: ps.stats.P99, dp99: ds.stats.P99})
	}
	cpu := median(got, func(p pair) time.Duration { return p.cpu })
	r := sizingRate{Rate: rate, CPUPerRequest: cpu / time.Duration(n), Cores: cpu.Seconds() / d.Seconds(), MeasuredPairs: len(got), RequestsPerSet: n,
		ExtraMem: int64(median(got, func(p pair) time.Duration { return p.mem })),
		ProxyP50: median(got, func(p pair) time.Duration { return p.p50 }), ProxyP99: median(got, func(p pair) time.Duration { return p.p99 }),
		DirectP99: median(got, func(p pair) time.Duration { return p.dp99 })}
	if cpu > 0 {
		r.PerCore = float64(n) / cpu.Seconds()
	}
	return r
}

type measured struct {
	stats loadStats
	cpu   time.Duration
	peak  int64
}

// measureRound runs one load round on side, with this process's CPU time (user and system) over it
// and its peak Go memory, sampled every 20 ms.
func measureRound(t *testing.T, side *loadSide, rate int, d time.Duration) measured {
	t.Helper()
	runtime.GC()
	stop := make(chan struct{})
	var peak int64
	var wg sync.WaitGroup
	wg.Go(func() {
		tick := time.NewTicker(20 * time.Millisecond)
		defer tick.Stop()
		for {
			peak = max(peak, goMemory())
			select {
			case <-stop:
				return
			case <-tick.C:
			}
		}
	})
	start := cpuTime(t)
	stats := side.round(t, rate, d)
	cpu := cpuTime(t) - start
	close(stop)
	wg.Wait()
	return measured{stats: stats, cpu: cpu, peak: peak}
}

// sizeStdio wires the proxy in front of the fake stdio upstream (internal/testutil/fakestdio), opens
// a session for each user, which starts one upstream process each, and measures rounds at rate
// against direct, the HTTP upstream's direct side. Every request goes to the user's open session: an
// echo of 2 KB (as the HTTP mix's tool result), and every fifth a request answered after two progress
// notifications, streamed. The upstream processes' own CPU is not this process's and is not counted;
// the in-process HTTP upstream the direct side reaches is, so the proxy's figure is slightly low.
func sizeStdio(t *testing.T, direct *loadSide, rate, pairs int, d time.Duration) sizingStdio {
	t.Helper()
	bin, err := fakeStdio()
	if err != nil {
		t.Fatal(err)
	}
	env := append(stdioAuthEnv(t), "BYWARD_PUBLIC_URL=https://mcp.example.com/mcp", fmt.Sprintf("BYWARD_STDIO_MAX_PROCESSES=%d", loadUsers))
	cfg, _, err := config.Load([]string{"--", bin, "-mcp"}, env, os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	before := goMemory()
	proxy, tokens := serveLoadProxy(t, cfg, 0)
	arg := strings.Repeat("x", 2048)
	via := &loadSide{name: "stdio", base: proxy.URL, host: "mcp.example.com", client: loadClient(), tokens: tokens, body: func(k int) string {
		if k%5 == 4 {
			return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"progress","params":{}}`, k)
		}
		return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"echo","params":{"text":%q}}`, k, arg)
	}}
	via.openSessions(t)
	runtime.GC()
	procs, rss := processesRunning(t, bin)
	if procs != loadUsers {
		t.Fatalf("%d upstream processes run, want one for each of the %d users", procs, loadUsers)
	}
	return sizingStdio{Processes: procs, MemPerProcess: (goMemory() - before) / int64(procs), UpstreamRSS: rss / int64(procs),
		Rate: sizeRate(t, direct, via, rate, pairs, d)}
}

// processesRunning counts the processes running bin and sums their resident memory, from ps.
func processesRunning(t *testing.T, bin string) (n int, rss int64) {
	t.Helper()
	out, err := exec.Command("ps", "-A", "-o", "rss=,args=").Output()
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(out)) {
		kib, args, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok || !strings.HasPrefix(strings.TrimSpace(args), bin+" ") {
			continue
		}
		k, err := strconv.ParseInt(kib, 10, 64)
		if err != nil {
			t.Fatalf("ps: %q: %v", line, err)
		}
		n, rss = n+1, rss+k<<10
	}
	return n, rss
}

// cpuTime is the CPU time, user and system, this process has used.
func cpuTime(t *testing.T) time.Duration {
	t.Helper()
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		t.Fatal(err)
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

// goMemory is the memory the Go runtime holds from the operating system, less what it has returned:
// close to the process's resident memory.
func goMemory() int64 {
	s := []metrics.Sample{{Name: "/memory/classes/total:bytes"}, {Name: "/memory/classes/heap/released:bytes"}}
	metrics.Read(s)
	return int64(s[0].Value.Uint64() - s[1].Value.Uint64()) //nolint:gosec // G115: a process's memory, far below 2^63
}

// sizeRefresh measures n refresh grants at /token, one after another, each rotating the refresh
// token the one before returned, on the proxy wired as in production with its SQLite store. The IdP
// adapter is refreshingIdP, which answers at once without signing, so the figure is byward's own.
// Each comes from its own address, so the per-address limit lets every one through.
func sizeRefresh(t *testing.T, n int) sizingRefresh {
	t.Helper()
	cfg := loadConfig(t, "https://mcp.example.com/mcp")
	s, wired, _, _ := signedInServer(t, cfg)
	rt := seedSignedInUser(t, wired, "sizing-grant", time.Now())
	lat := make([]time.Duration, n)
	start := cpuTime(t)
	for i := range n {
		form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {"test-app"}}
		r := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/token", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.RemoteAddr = fmt.Sprintf("10.%d.%d.%d:1", i>>16&255, i>>8&255, i&255)
		w := httptest.NewRecorder()
		began := time.Now()
		s.Public.Handler.ServeHTTP(w, r)
		lat[i] = time.Since(began)
		var body struct {
			RefreshToken string `json:"refresh_token"`
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.RefreshToken == "" {
			t.Fatalf("refresh %d: %d %s", i, w.Code, w.Body)
		}
		rt = body.RefreshToken
	}
	cpu := cpuTime(t) - start
	slices.Sort(lat)
	return sizingRefresh{Count: n, CPUPerRefresh: cpu / time.Duration(n), P50: quantile(lat, 0.5), P99: quantile(lat, 0.99)}
}

// sizeRebuild measures the deny list's full rebuild, which every replica runs every
// sizingRebuildEvery: it reads every revocation within the retention window from the SQLite store
// and builds the list again. The store holds sizingRevokedGrants revoked grants and
// sizingRevokedSubjects subject cut-offs.
func sizeRebuild(t *testing.T) sizingRebuild {
	t.Helper()
	cfg := loadConfig(t, "https://mcp.example.com/mcp")
	_, wired, _, _ := signedInServer(t, cfg)
	ctx := context.Background()
	now := time.Now()
	for i := range sizingRevokedGrants {
		id := fmt.Sprint("revoked-", i)
		g := store.Grant{ID: id, ClientID: "test-app", Subject: signedInSubject, Issuer: signedInIssuer,
			Resource: "https://mcp.example.com/mcp", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
		if _, err := wired.Store.CreateGrant(ctx, g); err != nil {
			t.Fatal(err)
		}
		if err := wired.Store.RevokeGrant(ctx, id, now); err != nil {
			t.Fatal(err)
		}
	}
	for i := range sizingRevokedSubjects {
		if err := wired.Store.RevokeSubject(ctx, fmt.Sprintf("%s:%08d-0000-0000-0000-000000000000", fixtureTenant, i), now, now); err != nil {
			t.Fatal(err)
		}
	}
	revs, err := wired.Store.Revocations(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(revs) != sizingRevokedGrants+sizingRevokedSubjects {
		t.Fatalf("the store holds %d revocations, want %d", len(revs), sizingRevokedGrants+sizingRevokedSubjects)
	}
	l := denylist.New(wired.Store, time.Now)
	if err := l.Sync(ctx); err != nil { // warm-up
		t.Fatal(err)
	}
	startCPU, began := cpuTime(t), time.Now()
	for range sizingRebuilds {
		if err := l.Sync(ctx); err != nil {
			t.Fatal(err)
		}
	}
	return sizingRebuild{Revocations: len(revs), CPU: (cpuTime(t) - startCPU) / sizingRebuilds, Wall: time.Since(began) / sizingRebuilds, Every: sizingRebuildEvery}
}

func (r sizingResult) write(t *testing.T, path string) {
	t.Helper()
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // G301: a results directory
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil { //nolint:gosec // G306: results, not a secret
		t.Fatal(err)
	}
}
