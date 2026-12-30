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
	redirecting := httptest.NewServer(http.RedirectHandler("http://canary.invalid/x", http.StatusTemporaryRedirect))
	t.Cleanup(redirecting.Close)
	moved := redirecting.URL
	forbidden, busy := answering(http.StatusForbidden), answering(http.StatusServiceUnavailable)
	plain := strings.Replace(forbidden, "http://", "https://", 1)
	const hidden = "the reason is not shown, since it can quote what the collector or an environment proxy answered"
	for _, tc := range []struct {
		name, protocol, endpoint, proxy, want string
		limit                                 string // ms, the export's: long where the case doesn't wait for it, below the first retry (2.5 s) where it does
	}{
		{"the collector refuses", "http/protobuf", forbidden, "", "the trace export to " + forbidden + " failed: the answer was HTTP 403", "20000"},
		{"the collector speaks plain HTTP", "http/protobuf", plain, "", "the trace export to " + plain + " failed: the endpoint is https, but the answer was plain HTTP", "20000"},
		{"the collector redirects", "http/protobuf", moved, "", "the trace export failed: the answer redirected it to an address that is not shown", "20000"},
		{"the endpoint lacks its scheme", "http/protobuf", "localhost:4318", "", "the trace export failed: the OTLP endpoint has no host: write it as http://host:port or https://host:port", "20000"},
		{"gRPC, to an HTTP port", "grpc", forbidden, "", "the trace export failed: gRPC code Unavailable: the answer was HTTP/1: is it an HTTP port?", "2400"},
		{"the collector never answers", "http/protobuf", silent, "", "the trace export to " + silent + " failed: it did not end in time", "1000"},
		{"the collector is busy", "http/protobuf", busy, "", "the trace export failed: the answer was HTTP 429, 502, 503 or 504", "2400"},
		{"a proxy refuses, over HTTP", "http/protobuf", "https://collector.example:4318", refusing(), "the trace export to https://collector.example:4318 failed: " + hidden, "20000"},
		{"a proxy refuses, over gRPC", "grpc", "https://collector.example:4317", refusing(), "the trace export failed: gRPC code Unavailable: failed to do connect handshake", "2400"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearOTELEnv(t)
			t.Setenv("OTEL_TRACES_EXPORTER", "otlp")
			t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", tc.protocol)
			t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", tc.endpoint+"/canary-path")
			t.Setenv("OTEL_BSP_EXPORT_TIMEOUT", tc.limit)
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
		"a refusal that speaks of a partial success":        {errors.New("traces export: failed to send to " + target + ": 400 Bad Request (body: OTLP partial success retry-able request failure: body: x)"), failed + "the answer was HTTP 400"},
		"the exporter's own time limit":                     {post(errors.New("exporter export timeout")), failed + "it did not end in time"},
		"a timeout":                                         {post(context.DeadlineExceeded), failed + "it did not end in time"},
		"an end":                                            {post(context.Canceled), failed + "it did not end in time"},
		"anything else":                                     {post(errors.New("canary")), failed + "the reason is not shown, since it can quote what the collector or an environment proxy answered"},
		"a redirect":                                        {fmt.Errorf("traces export: %w", &url.Error{Op: "Post", URL: "https://canary.example/x", Err: &net.OpError{Op: "dial", Err: errors.New("lookup canary.example")}}), "the trace export failed: the answer redirected it to an address that is not shown"},
		"a redirect to a scheme":                            {fmt.Errorf("traces export: %w", &url.Error{Op: "Post", URL: "canary://collector.example:4318/x", Err: errors.New("unsupported")}), "the trace export failed: the answer redirected it to an address that is not shown"},
		"a gRPC port, over HTTP":                            {post(errors.New(`net/http: HTTP/1.x transport connection broken: malformed HTTP response "canary"`)), failed + "the answer was not HTTP/1: is it a gRPC port?"},
		"a stalled answer":                                  {errors.New("traces export: processor export timeout"), "the trace export failed: it did not end in time"},
		"a limit during the TLS handshake":                  {fmt.Errorf("traces export: exporter export timeout: retry-able request failure: %w", &url.Error{Op: "Post", URL: target, Err: handshakeTimeout{}}), failed + "it did not end in time"},
		"https to a port that speaks no TLS":                {post(tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"}), failed + "the endpoint is https, but the answer was not TLS"},
		"an endpoint without a host":                        {fmt.Errorf("traces export: %w", &url.Error{Op: "Post", URL: "http:///canary", Err: errors.New("http: no Host in request URL")}), "the trace export failed: the OTLP endpoint has no host: write it as http://host:port or https://host:port"},
		"a limit alone":                                     {fmt.Errorf("traces export: %w", context.DeadlineExceeded), "the trace export failed: it did not end in time"},
		"an end alone":                                      {fmt.Errorf("traces export: %w", context.Canceled), "the trace export failed: it did not end in time"},
		"a busy answer, at the deadline":                    {errors.New("traces export: context deadline exceeded: retry-able request failure: body: canary"), "the trace export failed: the answer was HTTP 429, 502, 503 or 504"},
		"a busy answer, cancelled":                          {errors.New("traces export: context canceled: retry-able request failure: body: canary"), "the trace export failed: the answer was HTTP 429, 502, 503 or 504"},
		"a busy answer, out of retries":                     {errors.New("traces export: max retry time elapsed: retry-able request failure: body: canary"), "the trace export failed: the answer was HTTP 429, 502, 503 or 504"},
		"gRPC, a refusal in the words of a lost connection": {errors.New("traces export: rpc error: code = PermissionDenied desc = connection error: desc = \"transport: Error while dialing: dial tcp 192.0.2.1:99: connection refused"), "the trace export failed: gRPC code PermissionDenied"},
		"gRPC, a refusal in HTTP's words":                   {errors.New("traces export: rpc error: code = PermissionDenied desc = traces export: failed to send to https://canary.example/x: 200 OK"), "the trace export failed: gRPC code PermissionDenied"},
		"an unknown error that quotes gRPC's":               {errors.New("traces export: canary: traces export: rpc error: code = NotFound desc = x"), "the trace export failed: the reason is not shown, since it can quote what the collector or an environment proxy answered"},
		"gRPC, an unknown host":                             {errors.New("traces export: rpc error: code = Unavailable desc = name resolver error: produced zero addresses"), "the trace export failed: gRPC code Unavailable: no such host"},
		"gRPC, to an HTTP port":                             {errors.New("traces export: rpc error: code = Unavailable desc = connection error: desc = \"error reading server preface: http2: failed reading the frame payload: canary, note that the frame header looked like an HTTP/1.1 header\""), "the trace export failed: gRPC code Unavailable: the answer was HTTP/1: is it an HTTP port?"},
		"gRPC, a refusal over two lines":                    {errors.New("traces export: rpc error: code = PermissionDenied desc = canary\ncanary"), "the trace export failed: gRPC code PermissionDenied"},
		"a busy answer, at a limit":                         {errors.New("traces export: exporter export timeout: retry-able request failure: body: rpc error: code = Unknown desc = canary"), "the trace export failed: the answer was HTTP 429, 502, 503 or 504"},
		"a busy answer, retries over":                       {errors.New("traces export: max retry time would elapse: retry-able request failure: body: canary"), "the trace export failed: the answer was HTTP 429, 502, 503 or 504"},
		"gRPC, a refusal that quotes one":                   {errors.New("traces export: rpc error: code = PermissionDenied desc = rpc error: code = Canceled desc = connection error: desc = \"transport: Error while dialing: dial tcp 192.0.2.1:99: connection refused"), "the trace export failed: gRPC code PermissionDenied"},
		"gRPC, a proxy's answer that dials":                 {errors.New("traces export: rpc error: code = Unavailable desc = connection error: desc = \"transport: Error while dialing: failed to do connect handshake, response: \\\"canary dial tcp 192.0.2.1:99: connection refused"), "the trace export failed: gRPC code Unavailable: failed to do connect handshake"},
		"gRPC, a refusal":                                   {errors.New("traces export: rpc error: code = PermissionDenied desc = canary"), "the trace export failed: gRPC code PermissionDenied"},
		"gRPC, no such code":                                {errors.New("traces export: rpc error: code = canary desc = x"), "the trace export failed: the reason is not shown, since it can quote what the collector or an environment proxy answered"},
		"gRPC, no address":                                  {errors.New("traces export: rpc error: code = Unavailable desc = connection error: desc = \"transport: Error while dialing: dial tcp canary: connection refused"), "the trace export failed: gRPC code Unavailable: connection refused"},
		"gRPC, an address":                                  {errors.New("traces export: rpc error: code = Unavailable desc = connection error: desc = \"transport: Error while dialing: dial tcp [fe80::1%canary]:4317: canary"), "the trace export failed: gRPC code Unavailable dialling [fe80::1]:4317"},
	} {
		if got := shownError(tc.err, "collector.example:4318"); got != tc.want {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
}

// Without a host to compare, as for an endpoint written without its scheme, a request's error names neither a host nor a cause: a
// redirect could have chosen both.
func TestAnExportErrorNamesNoHostWithoutOneConfigured(t *testing.T) {
	err := fmt.Errorf("traces export: %w", &url.Error{Op: "Post", URL: "http://canary.example/x", Err: io.EOF})
	const want = "the trace export failed: the reason is not shown, since it can quote what the collector or an environment proxy answered"
	if got := shownError(err, ""); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// The host an export's error may name is the one the exporter sends to: the traces endpoint's before the general one's,
// and the exporter's default without either.
func TestTheCollectorsHostIsTheOneTheExporterSendsTo(t *testing.T) {
	const general, traces = "OTEL_EXPORTER_OTLP_ENDPOINT", "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"
	for name, tc := range map[string]struct {
		env  map[string]string
		want string
	}{
		"neither":         {nil, "localhost:4318"},
		"the general one": {map[string]string{general: "https://a.example:4318/x"}, "a.example:4318"},
		"both":            {map[string]string{general: "https://a.example", traces: "http://b.example"}, "b.example"},
		"no scheme":       {map[string]string{general: "localhost:4318"}, ""},
		"an empty port":   {map[string]string{general: "http://a.example:"}, "a.example"},
	} {
		if got := collectorHost(func(k string) string { return tc.env[k] }); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

// handshakeTimeout is net/http's error for a TLS handshake over its own limit, whose type it doesn't export.
type handshakeTimeout struct{}

func (handshakeTimeout) Error() string { return "net/http: TLS handshake timeout" }
func (handshakeTimeout) Timeout() bool { return true }
