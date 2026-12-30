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

// httpAnswer finds the status of the answer at the start of otlptracehttp's error (client.go), which goes on with
// the status text and the whole answer. Only at the start: an answer could hold the same words.
var httpAnswer = regexp.MustCompile("^" + exportFailed + `failed to send to (\S+): ([0-9]{3})\b`)

// timedOut are the causes the exporter and the SDK give an export's own time limit, which net/http reports in place
// of context.DeadlineExceeded.
var timedOut = []string{"exporter export timeout", "processor export timeout"}

// grpcCodes are gRPC's status codes but OK, as its errors name them.
var grpcCodes = []string{"Canceled", "Unknown", "InvalidArgument", "DeadlineExceeded", "NotFound", "AlreadyExists", "PermissionDenied",
	"ResourceExhausted", "FailedPrecondition", "Aborted", "OutOfRange", "Unimplemented", "Internal", "Unavailable", "DataLoss", "Unauthenticated"}

// grpcCauses are the causes a gRPC error is shown with, when it names one: gRPC keeps only the text of what went
// wrong, which can hold the collector's or a proxy's answer.
var grpcCauses = []string{"connection refused", "no such host", "i/o timeout", "connection reset by peer", "failed to verify certificate",
	"first record does not look like a TLS handshake", "failed to do connect handshake"}

// dialled finds the address a gRPC error says could not be dialled.
var dialled = regexp.MustCompile(`dial tcp (\S+): `)

// shownError is err, one OpenTelemetry reports, as the log may show it. A failed export's error quotes the
// endpoint's path, where some collectors take a token, and what the collector or an environment proxy answered,
// which could repeat a credential (invariant 2, #1321): it is shown as a cause that
// quotes neither, and the endpoint's scheme and host where the error names it. Any other error is the SDK's own.
func shownError(err error) string {
	said := err.Error()
	if !strings.HasPrefix(said, exportFailed) {
		return said
	}
	if strings.HasPrefix(said, exportFailed+"OTLP partial success") { // at the start, as httpAnswer
		return "the collector rejected some spans of a trace export, or answered it with a warning"
	}
	to := ""
	answer := httpAnswer.FindStringSubmatch(said)
	if answer != nil {
		to = schemeAndHost(answer[1])
	}
	if ue := (*url.Error)(nil); errors.As(err, &ue) {
		to = schemeAndHost(ue.URL)
	}
	return "the trace export" + to + " failed: " + exportCause(err, said, answer)
}

// exportCause is why the export that gave err failed. said is err's text and answer httpAnswer's match in it.
func exportCause(err error, said string, answer []string) string {
	var (
		op  *net.OpError
		ue  *url.Error
		crt *tls.CertificateVerificationError
	)
	switch {
	case answer != nil:
		return "the answer was HTTP " + answer[2]
	case strings.Contains(said, "retry-able request failure: body: "):
		return "the answer was HTTP 429, 502, 503 or 504"
	case errors.As(err, &crt):
		return logging.BodyError(crt).Error()
	case errors.As(err, &op): // dialling, reading or writing names addresses only, but a proxy's certificate names more
		return logging.BodyError(op).Error()
	case errors.As(err, &ue) && slices.Contains(timedOut, ue.Err.Error()):
		return "it did not end in time"
	case errors.Is(err, http.ErrSchemeMismatch):
		return "the endpoint is https, but the answer was plain HTTP"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "the connection was closed before an answer"
	}
	for _, code := range grpcCodes {
		if !strings.Contains(said, "rpc error: code = "+code+" ") {
			continue
		}
		why := ""
		if m := dialled.FindStringSubmatch(said); m != nil {
			if a, err := netip.ParseAddrPort(m[1]); err == nil { // so it is an address, whoever wrote the text; a zone is free text
				why = " dialling " + netip.AddrPortFrom(a.Addr().WithZone(""), a.Port()).String()
			}
		}
		for _, cause := range grpcCauses {
			if strings.Contains(said, cause) {
				why += ": " + cause
				break
			}
		}
		return "gRPC code " + code + why
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return "it did not end in time"
	}
	return "the reason is not shown, since it can quote what the collector or an environment proxy answered"
}

// schemeAndHost is " to scheme://host" of the URL raw, or "" when it has none.
func schemeAndHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return " to " + (&url.URL{Scheme: u.Scheme, Host: u.Host}).String()
}
