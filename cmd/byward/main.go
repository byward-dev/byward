// Command byward is an auth-only proxy that puts an MCP server behind OAuth 2.1 / OIDC.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/isolation"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/server"
	"github.com/byward-dev/byward/internal/tracing"
)

// getenv looks names up in environ, the same environment the configuration was read from.
func getenv(environ []string) func(string) string {
	return func(name string) string {
		for _, kv := range environ {
			if k, v, ok := strings.Cut(kv, "="); ok && k == name {
				return v
			}
		}
		return ""
	}
}

// Exit codes: configuration errors are distinct from runtime failures (ADR-0020 §5).
const (
	exitOK      = 0
	exitRuntime = 1
	exitConfig  = 2
)

// reportConfigError writes err to stderr as "byward: configuration error: <err>" and returns
// exitConfig (ADR-0020 §5).
func reportConfigError(stderr io.Writer, err error) int {
	_, _ = fmt.Fprintf(stderr, "byward: configuration error: %v\n", err)
	return exitConfig
}

// running is the proxy once it has started, for a second stop signal to kill its upstream.
var running atomic.Pointer[server.Servers]

func main() {
	// byward re-runs itself as the stdio launcher (ADR-0003 as amended for #182): dispatch it before
	// anything else, so the launcher reads no configuration and opens nothing before it confines itself.
	isolation.LaunchIfAsked(os.Args)
	// Here, not in run: a test binary runs run, and starts children of its own, which a reaper
	// would take for orphans (#1183).
	if err := isolation.ChildSubreaper(); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "byward: %v\n", err)
		os.Exit(exitRuntime)
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	ctx, stop := context.WithCancel(context.Background())
	go func() {
		<-signals
		stop() // the first signal: shut down within server.ShutdownTimeout
		// A second ends the process at once (#710): the upstream's processes are killed, as they would
		// outlive it in their own process groups, then the signal takes its default action.
		sig := <-signals
		ending.Store(true) // main must not exit 0 first, once the kill lets Run return
		if s := running.Load(); s != nil {
			s.Kill()
		}
		signal.Reset(os.Interrupt, syscall.SIGTERM)
		if s, ok := sig.(syscall.Signal); ok {
			_ = syscall.Kill(os.Getpid(), s)
		}
		// A signal ignored when byward started (SIGINT under nohup or &) stays ignored after Reset.
		time.Sleep(time.Second)
		os.Exit(exitRuntime)
	}()
	code := run(ctx, os.Args[1:], os.Environ(), os.Stdout, os.Stderr)
	if ending.Load() {
		select {} // the signal goroutine ends the process
	}
	stop()
	os.Exit(code)
}

// forgetSecretVariables unsets each environment variable a secret was read from, once the
// configuration is loaded (ADR-0036 §2): Load read it once, from environ, and nothing reads it again.
// No child process inherits byward's environment in any case (TestNoChildProcessInheritsTheEnvironment).
func forgetSecretVariables(cfg *config.Config) {
	for _, s := range cfg.SecretsFromEnvironment() {
		_ = os.Unsetenv(s.Variable) // fails only for a name with = or NUL, which Load never reads
	}
}

// ending is set once a second stop signal is ending the process.
var ending atomic.Bool

// nonDumpable is isolation.NonDumpable; a test makes it fail.
var nonDumpable = isolation.NonDumpable

func run(ctx context.Context, args, environ []string, stdout, stderr io.Writer) int {
	// First, for every command: until it holds, a process of byward's uid can read its environment (#786).
	if err := nonDumpable(); err != nil {
		_, _ = fmt.Fprintf(stderr, "byward: %v\n", err)
		return exitRuntime
	}
	defer logging.TakeStandardLog(logging.New(stderr, "text"))() // a command's; the proxy's own log follows
	if len(args) > 0 {
		if c, ok := commands[args[0]]; ok {
			return c.run(ctx, args[1:], environ, stdout, stderr)
		}
	}
	cfg, act, err := config.Load(args, environ, os.ReadFile)
	if err == nil && cfg != nil {
		forgetSecretVariables(cfg)
	}
	switch {
	case config.IsHelp(err):
		_, _ = io.WriteString(stdout, config.Usage()+commandsUsage())
		return exitOK
	case err != nil:
		return reportConfigError(stderr, fmt.Errorf("%w%s", err, commandHint(args)))
	case act.Version:
		printVersion(stdout, act.JSON)
		return exitOK
	case act.PrintConfig:
		for _, v := range cfg.Shown() {
			_, _ = fmt.Fprintf(stdout, "%s=%s (%s)\n", v.Name, v.Value, v.Source)
		}
		for _, v := range cfg.AccessPointers() {
			_, _ = fmt.Fprintf(stdout, "%s=%s (%s)\n", v.Name, v.Value, v.Source)
		}
		return exitOK
	}

	log := logging.New(stderr, cfg.LogFormat)
	defer logging.TakeStandardLog(log)()
	log.Info("starting", "version", buildInfo().Version)
	for _, v := range cfg.Shown() {
		log.Info("config", "setting", v.Name, "value", v.Value, "source", v.Source)
	}
	for _, r := range cfg.Relaxations {
		log.Warn("development mode relaxation", "relaxation", r)
	}
	for _, s := range cfg.SecretsFromEnvironment() { // named, never its value, in any mode: the file form is preferred (ADR-0036 §2)
		log.Warn("secret read from the environment", "setting", s.From, "variable", s.Variable)
	}
	if cfg.NoAuth {
		log.Warn("to require sign-in, remove BYWARD_INSECURE_NO_AUTH and configure an IdP; see docs/reference/settings.md", "relaxation", "next step")
	}
	// Traces only when the operator sets OTEL_TRACES_EXPORTER (ADR-0021 §9).
	tracingOn, stopTracing, err := tracing.Setup(ctx, getenv(environ), buildInfo().Version, log)
	if err != nil {
		return reportConfigError(stderr, fmt.Errorf("OTEL_* tracing settings: %w", err))
	}
	defer func() {
		flushCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), tracingFlushFor(ctx))
		defer cancel()
		_ = stopTracing(flushCtx)
	}()
	if tracingOn {
		log.Info("tracing on", "reason", "OTEL_TRACES_EXPORTER is set")
	}
	srv, err := server.New(ctx, cfg, log)
	if errors.Is(err, context.Canceled) && ctx.Err() != nil { // stopped while it started, as asked: no configuration error
		log.Info("stopped during startup", "reason", "signal")
		return exitOK
	}
	if err != nil {
		return reportConfigError(stderr, err)
	}
	running.Store(srv)
	if err := server.Run(ctx, srv, log); err != nil {
		log.Error("stopped", "error", err)
		return exitRuntime
	}
	return exitOK
}

// tracingFlushFor bounds the tracing flush at the exit: after a stop, server.FlushReserve, the part
// of server.ShutdownTimeout kept for it; after a failure, 5 s.
func tracingFlushFor(ctx context.Context) time.Duration {
	if ctx.Err() != nil {
		return server.FlushReserve
	}
	return 5 * time.Second
}

type version struct {
	Version   string `json:"version"`
	Revision  string `json:"revision,omitempty"`
	Time      string `json:"time,omitempty"`
	Modified  bool   `json:"modified,omitempty"`
	GoVersion string `json:"go_version"`
}

func buildInfo() version {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return version{Version: "unknown"}
	}
	v := version{Version: bi.Main.Version, GoVersion: bi.GoVersion}
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			v.Revision = s.Value
		case "vcs.time":
			v.Time = s.Value
		case "vcs.modified":
			v.Modified = s.Value == "true"
		}
	}
	return v
}

func printVersion(w io.Writer, asJSON bool) {
	v := buildInfo()
	if asJSON {
		_ = json.NewEncoder(w).Encode(v)
		return
	}
	_, _ = fmt.Fprintf(w, "byward %s (%s, %s)\n", v.Version, v.Revision, v.GoVersion)
}
