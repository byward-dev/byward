package tracing

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/byward-dev/byward/internal/logging"
)

// exportFailed is how otlptrace (v1.48.0, exporter.go) begins the error of a failed export, over HTTP and gRPC.
const exportFailed = "traces export: "

// retriesEnded matches what the exporters' retry.go puts before the last error once they stop retrying.
const retriesEnded = "(?:(?:exporter export timeout|processor export timeout|context deadline exceeded|context canceled|max retry time elapsed|max retry time would elapse): )?"

// notShown stands in for a cause byward does not know, and so may be the text of a peer.
const notShown = "the reason is not shown, since it can quote what the collector or an environment proxy answered"

// Every text below is looked for where the exporter, the SDK or gRPC writes it, never anywhere in the error: what
// a peer answered comes after it, and could hold the same words. Only gRPC's description can be a peer's from its start.
var (
	// httpAnswer finds the status of the answer in otlptracehttp's error (client.go), which goes on with the status
	// text and the whole answer.
	httpAnswer = regexp.MustCompile("^" + exportFailed + `failed to send to (\S+): ([0-9]{3})\b`)
	// retried finds an answer whose status asks for a retry, which otlptracehttp's error leaves out.
	retried = regexp.MustCompile("^" + exportFailed + retriesEnded + "retry-able request failure: body: ")
	// grpcAnswer finds the code and the description in gRPC's error.
	grpcAnswer = regexp.MustCompile("(?s)^" + exportFailed + retriesEnded + "rpc error: code = ([A-Za-z]+) desc = (.*)$")
	// notConnected finds the reason in the description gRPC gives when it has no connection. A collector can send the
	// same words: only an address and fixed texts are taken from them.
	notConnected = regexp.MustCompile(`(?s)^connection error: desc = "(?:transport|error reading server preface): (.*)$`)
	// dialled finds the address in a notConnected reason that could not be dialled.
	dialled = regexp.MustCompile(`^Error while dialing: dial tcp (\S+): `)
)

// timedOut are the causes the exporter and the SDK give an export's own time limit, which net/http reports in place
// of context.DeadlineExceeded.
var timedOut = []string{"exporter export timeout", "processor export timeout"}

// grpcCodes are gRPC's status codes but OK, as its errors name them.
var grpcCodes = []string{"Canceled", "Unknown", "InvalidArgument", "DeadlineExceeded", "NotFound", "AlreadyExists", "PermissionDenied",
	"ResourceExhausted", "FailedPrecondition", "Aborted", "OutOfRange", "Unimplemented", "Internal", "Unavailable", "DataLoss", "Unauthenticated"}

// grpcCauses are the causes a notConnected reason is shown with, when it names one. A proxy's refusal comes first:
// its reason goes on with the proxy's answer.
var grpcCauses = []string{"failed to do connect handshake", "connection refused", "no such host", "i/o timeout", "connection reset by peer",
	"failed to verify certificate", "first record does not look like a TLS handshake"}

// shownError is err, one OpenTelemetry reports, as the log may show it. A failed export's error quotes the
// endpoint's path, where some collectors take a token, and what the collector or an environment proxy answered,
// which could repeat a credential (invariant 2, #1321): it is shown as a cause that quotes neither, and the
// scheme and host of the endpoint, whose host is collector, where the error names it. Any other error is the SDK's own.
func shownError(err error, collector string) string {
	said := err.Error()
	switch {
	case !strings.HasPrefix(said, exportFailed):
		return said
	case strings.HasPrefix(said, exportFailed+"OTLP partial success"):
		return "the collector rejected some spans of a trace export, or answered it with a warning"
	case retried.MatchString(said):
		return "the trace export failed: the answer was HTTP 429, 502, 503 or 504"
	}
	if m := httpAnswer.FindStringSubmatch(said); m != nil {
		return "the trace export" + to(m[1]) + " failed: the answer was HTTP " + m[2]
	}
	if ue := (*url.Error)(nil); errors.As(err, &ue) {
		if ue.Err.Error() == "http: no Host in request URL" {
			return "the trace export failed: the OTLP endpoint has no host: write it as http://host:port or https://host:port"
		}
		if collector == "" { // an endpoint written without a scheme: a redirect can't be told
			return "the trace export failed: " + notShown
		}
		if u, err := url.Parse(ue.URL); err != nil || u.Host != collector || u.Scheme != "http" && u.Scheme != "https" {
			return "the trace export failed: the answer redirected it to an address that is not shown" // one the peer chose
		}
		return "the trace export" + to(ue.URL) + " failed: " + httpCause(ue)
	}
	if m := grpcAnswer.FindStringSubmatch(said); m != nil && slices.Contains(grpcCodes, m[1]) {
		why := ""
		if m[1] == "Unavailable" { // gRPC's own code for a connection it could not make
			why = grpcCause(m[2])
		}
		return "the trace export failed: gRPC code " + m[1] + why
	}
	if slices.ContainsFunc(timedOut, func(t string) bool { return strings.HasPrefix(said, exportFailed+t) }) ||
		errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return "the trace export failed: it did not end in time"
	}
	return "the trace export failed: " + notShown
}

// httpCause is why the request that gave ue got no answer.
func httpCause(ue *url.Error) string {
	var (
		op  *net.OpError
		crt *tls.CertificateVerificationError
	)
	said := ue.Err.Error()
	switch {
	case errors.As(ue, &crt):
		return logging.BodyError(crt).Error()
	case errors.As(ue, &op): // dialling, reading or writing names addresses only, but a proxy's certificate names more
		return logging.BodyError(op).Error()
	case slices.Contains(timedOut, said), ue.Timeout(), errors.Is(ue, context.Canceled):
		return "it did not end in time"
	case errors.As(ue, new(tls.RecordHeaderError)):
		return "the endpoint is https, but the answer was not TLS"
	case errors.Is(ue, http.ErrSchemeMismatch):
		return "the endpoint is https, but the answer was plain HTTP"
	case strings.HasPrefix(said, "net/http: HTTP/1.x transport connection broken: malformed HTTP response"):
		return "the answer was not HTTP/1: is it a gRPC port?"
	case errors.Is(ue, io.EOF), errors.Is(ue, io.ErrUnexpectedEOF):
		return "the connection was closed before an answer"
	}
	return notShown
}

// grpcCause is what gRPC's description says of a connection it could not make, after the code, and "" for any
// other: that is the collector's.
func grpcCause(description string) string {
	if description == "name resolver error: produced zero addresses" {
		return ": no such host"
	}
	m := notConnected.FindStringSubmatch(description)
	if m == nil {
		return ""
	}
	if strings.Contains(m[1], "looked like an HTTP/1.1 header") {
		return ": the answer was HTTP/1: is it an HTTP port?"
	}
	why := ""
	if d := dialled.FindStringSubmatch(m[1]); d != nil {
		if a, err := netip.ParseAddrPort(d[1]); err == nil { // a zone is free text
			why = " dialling " + netip.AddrPortFrom(a.Addr().WithZone(""), a.Port()).String()
		}
	}
	for _, cause := range grpcCauses {
		if strings.Contains(m[1], cause) {
			return why + ": " + cause
		}
	}
	return why
}

// to is " to scheme://host" of the URL raw, or "" when it has none.
func to(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return " to " + (&url.URL{Scheme: u.Scheme, Host: u.Host}).String()
}
