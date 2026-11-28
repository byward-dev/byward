package tracing

import (
	"context"
	"log/slog"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/testutil/silentport"
	"go.opentelemetry.io/otel"
)

// exporting reports whether a goroutine is inside the OTLP exporter's upload.
func exporting() bool {
	buf := make([]byte, 1<<20)
	return strings.Contains(string(buf[:runtime.Stack(buf, true)]), "otlptracehttp.(*client).UploadTraces")
}

// A shutdown whose flush runs out ends the export still under way, so no exporter goroutine
// outlives it (#710): against a collector that never answers, the SDK's export would otherwise
// go on for a minute or more under the exporter's own timeout and retries, past the proxy's exit.
func TestAShutdownThatRunsOutLeavesNoExportRunning(t *testing.T) {
	clearOTELEnv(t)
	restoreGlobals(t)
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy"} {
		t.Setenv(k, "")
	}
	t.Setenv("OTEL_TRACES_EXPORTER", "otlp")
	t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf")
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://"+silentport.Addr(t))
	enabled, shutdown, err := Setup(context.Background(), os.Getenv, "test", slog.New(slog.DiscardHandler))
	if err != nil || !enabled {
		t.Fatalf("Setup: enabled=%v err=%v", enabled, err)
	}
	_, span := otel.Tracer("test").Start(context.Background(), "span")
	span.End()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_ = shutdown(ctx) // the flush runs out: the collector never answers
	for deadline := time.Now().Add(time.Second); exporting(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("an OTLP export still runs a second after the shutdown returned")
		}
	}
}
