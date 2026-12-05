package server

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/doctor"
	"github.com/byward-dev/byward/internal/testutil/logsink"
)

// withoutLandlock makes the running host one whose kernel has no Landlock, for the test.
func withoutLandlock(t *testing.T) {
	t.Helper()
	real := hostIsolation
	hostIsolation = func() isolationHost {
		h := real()
		h.abi, h.goos = func() (int, error) { return 0, syscall.ENOSYS }, "linux"
		return h
	}
	t.Cleanup(func() { hostIsolation = real })
}

// Under auto without Landlock, the plan's failure is the operator's only sign that upstream
// processes run unisolated: startup logs it, check --offline prints it and doctor fails on it. Under
// on, startup and check refuse.
func TestTheIsolationPlanReachesTheStartupLogCheckAndDoctor(t *testing.T) {
	withoutLandlock(t)
	env, _ := stdioEnv(t, stdioAuthEnv(t))
	cfg, _, err := config.Load(nil, env, os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	const cause = "Landlock is unavailable: the kernel was built without Landlock"

	logs := &logsink.Buffer{}
	up, err := newUpstream(cfg, slog.New(slog.NewJSONHandler(logs, nil)), Observability{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = up.shutdown(context.Background()) })
	if out := logs.String(); !strings.Contains(out, `"level":"WARN"`) || !strings.Contains(out, cause) || !strings.Contains(out, `"setting":"BYWARD_STDIO_ISOLATION"`) {
		t.Errorf("startup log %s, want a WARN naming the cause and the setting", out)
	}

	rep, err := CheckOfflineReport(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(warningsText(rep.Warnings), cause) {
		t.Errorf("check --offline warnings %+v, want one naming the cause", rep.Warnings)
	}

	d, err := Doctor(context.Background(), cfg, DoctorOptions{IdP: fixtureEntra(t).HTTPClient(), Proxy: &http.Client{Transport: refuse{}}})
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, c := range d.Checks {
		if c.Name == doctor.CheckStdioIsolation.Name() {
			found = c.Status == doctor.Fail && strings.Contains(c.Message, cause)
		}
	}
	if !found {
		t.Errorf("doctor checks %+v, want stdio isolation failing with the cause", d.Checks)
	}

	cfg.StdioIsolation = "on"
	const refusal = "BYWARD_STDIO_ISOLATION is on, but " + cause
	if _, err := CheckOfflineReport(cfg); err == nil || !strings.Contains(err.Error(), refusal) {
		t.Errorf("check --offline under on: %v, want the refusal", err)
	}
	if _, err := newUpstream(cfg, slog.New(slog.DiscardHandler), Observability{}, nil, nil); err == nil || !strings.Contains(err.Error(), refusal) {
		t.Errorf("startup under on: %v, want the refusal", err)
	}
}

func warningsText(ws []Warning) string {
	var b strings.Builder
	for _, w := range ws {
		b.WriteString(w.Message + "\n")
	}
	return b.String()
}
