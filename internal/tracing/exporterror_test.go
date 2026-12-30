package tracing

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"syscall"
	"testing"

	"github.com/byward-dev/byward/internal/testutil/fakeenvproxy"
	"github.com/byward-dev/byward/internal/testutil/rerun"
	"github.com/byward-dev/byward/internal/testutil/silentport"
)

// A failed export is logged with the collector's scheme and host and what went wrong, never with the endpoint's path,
// where a collector may take a token, nor with what the collector or an environment proxy answered (#1321).
func TestAFailedTraceExportIsLoggedWithoutTheEndpointsPathOrTheAnswer(t *testing.T) {
	if rerun.Child() {
		failAnExport(t)
		return
	}
	answering := func(status int) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = io.WriteString(w, "canary-body traces export: failed to send to https://canary.example/x: 403 rpc error: code = canary-body desc = ")
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	refusing := func() string {
		p := fakeenvproxy.Start(t, 1, func(c net.Conn) { _, _ = io.WriteString(c, "HTTP/1.1 407 canary-proxy\r\nContent-Length: 0\r\n\r\n") })
		return "http://" + p.Addr
	}
	silent := "http://" + silentport.Addr(t)
	forbidden, busy := answering(http.StatusForbidden), answering(http.StatusServiceUnavailable)
	plain := strings.Replace(forbidden, "http://", "https://", 1)
	const hidden = "the reason is not shown, since it can quote what the collector or an environment proxy answered"
	for _, tc := range []struct{ name, protocol, endpoint, proxy, want string }{
		{"the collector refuses", "http/protobuf", forbidden, "", "the trace export to " + forbidden + " failed: the answer was HTTP 403"},
		{"the collector speaks plain HTTP", "http/protobuf", plain, "", "the trace export to " + plain + " failed: the endpoint is https, but the answer was plain HTTP"},
		{"the collector never answers", "http/protobuf", silent, "", "the trace export to " + silent + " failed: it did not end in time"},
		{"the collector is busy", "http/protobuf", busy, "", "the trace export failed: the answer was HTTP 429, 502, 503 or 504"},
		{"a proxy refuses, over HTTP", "http/protobuf", "https://collector.example:4318", refusing(), "the trace export to https://collector.example:4318 failed: " + hidden},
		{"a proxy refuses, over gRPC", "grpc", "https://collector.example:4317", refusing(), "the trace export failed: gRPC code Unavailable: failed to do connect handshake"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearOTELEnv(t)
			t.Setenv("OTEL_TRACES_EXPORTER", "otlp")
			t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", tc.protocol)
			t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", tc.endpoint+"/canary-path")
			t.Setenv("OTEL_BSP_EXPORT_TIMEOUT", "1000") // ms: the export's retries end within it
			t.Setenv("GRPC_GO_LOG_SEVERITY_LEVEL", "")
			got := rerun.Run(t, "TestAFailedTraceExportIsLoggedWithoutTheEndpointsPathOrTheAnswer", rerun.ProxyEnv(tc.proxy)...)
			if !strings.Contains(got, `level=WARN msg="tracing error" error="`+tc.want+`"`) || strings.Contains(got, "canary") {
				t.Fatalf("child output %q\nwant %q and no canary", got, tc.want)
			}
		})
	}
}

// Each kind of export error is shown by its cause alone, and an error of the SDK's own, which quotes no answer, as
// it is.
func TestATracingErrorIsShownByItsCause(t *testing.T) {
	const target = "https://collector.example:4318/canary/v1/traces"
	post := func(err error) error {
		return fmt.Errorf("traces export: %w", &url.Error{Op: "Post", URL: target, Err: err})
	}
	const failed = "the trace export to https://collector.example:4318 failed: "
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"the SDK's own":         {errors.New("probe"), "probe"},
		"spans rejected":        {errors.New("traces export: OTLP partial success: canary (0 spans rejected)"), "the collector rejected some spans of a trace export, or answered it with a warning"},
		"a certificate's names": {post(&tls.CertificateVerificationError{Err: x509.HostnameError{Host: "collector.example", Certificate: &x509.Certificate{DNSNames: []string{"canary"}}}}), failed + "the server's certificate is not valid for collector.example"},
		"a failed dial":         {post(&net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}), failed + "dial tcp: connection refused"},
		"a closed connection":   {post(io.EOF), failed + "the connection was closed before an answer"},
		"a cut answer":          {post(io.ErrUnexpectedEOF), failed + "the connection was closed before an answer"},
		"a proxy's certificate": {post(&net.OpError{Op: "proxyconnect", Net: "tcp", Err: &tls.CertificateVerificationError{Err: x509.HostnameError{Host: "proxy.example", Certificate: &x509.Certificate{DNSNames: []string{"canary"}}}}}), failed + "the server's certificate is not valid for proxy.example"},
		"a proxy's unparsable certificate": {post(&net.OpError{Op: "proxyconnect", Net: "tcp", Err: errors.New(`tls: failed to parse certificate from server: x509: cannot parse URI "canary"`)}),
			failed + "proxyconnect tcp: tls: failed to parse certificate from server: x509: cannot parse URI … (not shown: it quotes what was received)"},
		"a refusal that speaks of a partial success": {errors.New("traces export: failed to send to " + target + ": 400 Bad Request (body: OTLP partial success)"), failed + "the answer was HTTP 400"},
		"the exporter's own time limit":              {post(errors.New("exporter export timeout")), failed + "it did not end in time"},
		"a timeout":                                  {post(context.DeadlineExceeded), failed + "it did not end in time"},
		"an end":                                     {post(context.Canceled), failed + "it did not end in time"},
		"anything else":                              {post(errors.New("canary")), failed + "the reason is not shown, since it can quote what the collector or an environment proxy answered"},
		"gRPC, a refusal":                            {errors.New("traces export: rpc error: code = PermissionDenied desc = canary"), "the trace export failed: gRPC code PermissionDenied"},
		"gRPC, no such code":                         {errors.New("traces export: rpc error: code = canary desc = x"), "the trace export failed: the reason is not shown, since it can quote what the collector or an environment proxy answered"},
		"gRPC, no address":                           {errors.New("traces export: rpc error: code = Unavailable desc = dial tcp canary: connection refused"), "the trace export failed: gRPC code Unavailable: connection refused"},
		"gRPC, an address":                           {errors.New("traces export: rpc error: code = Unavailable desc = dial tcp [fe80::1%canary]:4317: canary"), "the trace export failed: gRPC code Unavailable dialling [fe80::1]:4317"},
	} {
		if got := shownError(tc.err); got != tc.want {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
}
