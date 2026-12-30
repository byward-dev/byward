// Package tracing turns on OpenTelemetry traces only when the operator sets OTEL_TRACES_EXPORTER
// (ADR-0021 §9). With it unset nothing is exported and no connection is made: autoexport alone
// would default to OTLP on localhost:4318. When on, there is one HTTP server span per request,
// continuing an inbound `traceparent` header; the relay injects ours toward the upstream, and the
// MCP body (`params._meta`) is never read or changed. No MCP attributes while those conventions
// are Development.
package tracing

import (
	"github.com/byward-dev/byward/internal/envproxy"
	"github.com/byward-dev/byward/internal/logging"

	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-logr/logr"
	"go.opentelemetry.io/contrib/exporters/autoexport"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
	"go.opentelemetry.io/otel/trace"
)

const instrumentation = "github.com/byward-dev/byward"

// tracingError is the message every OpenTelemetry error is logged with.
const tracingError = "tracing error"

// propagator carries the trace context to the upstream: W3C trace context only.
var propagator propagation.TextMapPropagator = propagation.TraceContext{}

// Fields are the headers Inject sets on an upstream request, which the relay's strip cannot remove
// since Inject runs after it.
func Fields() []string { return propagator.Fields() }

// Setup installs the tracer provider, the W3C trace-context propagator, and an error handler and a
// logger that send OpenTelemetry's errors (a failed export, an exporter setting it rejects, an SDK
// setting it rejects) to log, when getenv("OTEL_TRACES_EXPORTER") is set, and returns a
// shutdown that flushes spans within its context, then ends any export still under way. Otherwise it changes nothing: the global provider and propagator stay
// no-ops, and an inbound `traceparent` reaches the upstream unchanged. Baggage is never propagated
// (it can carry user data).
func Setup(ctx context.Context, getenv func(string) string, version string, log *slog.Logger) (enabled bool, shutdown func(context.Context) error, err error) {
	noop := func(context.Context) error { return nil }
	if getenv("OTEL_TRACES_EXPORTER") == "" {
		return false, noop, nil
	}
	// The handler goes in before anything can report an error: the first one set is the one OTel's
	// default handler forwards to for good. settingErrors replaces it only while the SDK reads its
	// own settings.
	handler := errorHandler(log, envproxy.SettingMisread(), collectorHost(getenv))
	otel.SetErrorHandler(handler)
	exp, err := NewExporter(ctx, getenv, log)
	if err != nil {
		return false, noop, err
	}
	if exp == nil || autoexport.IsNoneSpanExporter(exp) {
		return false, noop, nil
	}
	ending := newEndingExporter(exp)
	otel.SetErrorHandler(settingErrors(log))
	tp, err := provider(ending, version)
	otel.SetErrorHandler(handler)
	if err != nil {
		return false, noop, err
	}
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagator)
	return true, flushThenEnd(tp, ending), nil
}

// NewExporter is the trace exporter Setup installs, built as startup builds it, for Setup and for
// `check --offline` (L157): nil when getenv("OTEL_TRACES_EXPORTER") is unset or empty; otherwise
// autoexport's exporter from the OTEL_* settings, which connects to nothing until a span is
// exported. Any error autoexport returns stops the proxy and fails check, deliberately stricter
// than the OTel specification's warn-and-ignore (ADR-0021 §9); today that is an unknown exporter,
// an OTLP protocol autoexport does not offer, or, over http/protobuf, an insecure endpoint
// (http:// or unix://, or OTEL_EXPORTER_OTLP_[TRACES_]INSECURE=true with an endpoint that is neither
// http:// nor https://) with a CA certificate or a client certificate and key. Since otlptracehttp
// v1.48.0 an https:// endpoint wins over the insecure setting and keeps TLS (#1143); an http:// one
// wins too, so byward refuses it with the insecure setting asking for TLS (insecureFalseOverHTTP).
// It first installs the redacting logger, a global,
// since the exporter logs a setting it cannot parse with its value, which can be a credential
// (#274). The caller shuts the exporter down.
func NewExporter(ctx context.Context, getenv func(string) string, log *slog.Logger) (sdktrace.SpanExporter, error) {
	if getenv("OTEL_TRACES_EXPORTER") == "" {
		return nil, nil
	}
	if getenv("OTEL_TRACES_EXPORTER") == "otlp" {
		if err := insecureFalseOverHTTP(getenv); err != nil {
			return nil, err
		}
	}
	otel.SetLogger(logr.New(otelLog{log}))
	exp, err := autoexport.NewSpanExporter(ctx)
	if err != nil {
		return nil, err // not autoexport's typed nil, whose Shutdown would panic
	}
	return exp, nil
}

// insecureFalseOverHTTP refuses an http:// endpoint whose insecure setting asked for TLS: since
// otlptracehttp and otlptracegrpc v1.48.0 the http scheme wins over OTEL_EXPORTER_OTLP_[TRACES_]INSECURE
// and the exporter sends in plaintext, headers included, where v1.47.0 used TLS (#1143). It reads the
// variables as their otlpconfig envconfig.go (v1.48.0) does: trimmed, an empty one unset, the traces
// variable after the general one, an endpoint that does not parse skipped, "true" in any case the only
// insecure value. The error names variables, never a value, which can hold a credential.
func insecureFalseOverHTTP(getenv func(string) string) error {
	endpoint, u := otlpEndpoint(getenv)
	var asksTLS string
	for _, name := range []string{"OTEL_EXPORTER_OTLP_INSECURE", "OTEL_EXPORTER_OTLP_TRACES_INSECURE"} {
		if v := strings.TrimSpace(getenv(name)); v != "" {
			asksTLS = name
			if strings.EqualFold(v, "true") {
				asksTLS = ""
			}
		}
	}
	if u == nil || strings.ToLower(u.Scheme) != "http" || asksTLS == "" {
		return nil
	}
	return errors.New(asksTLS + " asks for TLS, but the OTLP exporter sends to an http:// endpoint in plaintext (" +
		endpoint + "): write https://")
}

// otlpEndpoint is the OTLP endpoint the environment sets, and the variable that sets it, as the exporters'
// otlpconfig envconfig.go (v1.48.0) reads them (insecureFalseOverHTTP); nil when none does.
func otlpEndpoint(getenv func(string) string) (name string, endpoint *url.URL) {
	for _, n := range []string{"OTEL_EXPORTER_OTLP_ENDPOINT", "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"} {
		if v := strings.TrimSpace(getenv(n)); v != "" {
			if u, err := url.Parse(v); err == nil {
				name, endpoint = n, u
			}
		}
	}
	return name, endpoint
}

// collectorHost is the host[:port] otlptracehttp sends to: the endpoint's, without an empty port, as net/http writes
// it; "" for one without a host, such as localhost:4318, which lacks its scheme; or
// its default (otlpconfig options.go, v1.48.0).
func collectorHost(getenv func(string) string) string {
	if _, u := otlpEndpoint(getenv); u != nil {
		return strings.TrimSuffix(u.Host, ":")
	}
	return "localhost:4318"
}

// FileVariables are the variables the OTLP trace exporters read a file from when tracing is on:
// otlptracehttp's and otlptracegrpc's internal/otlpconfig/envconfig.go, v1.48.0. autoexport reads them
// from the process environment. A test requires byward to decide for each whether it is a secret.
func FileVariables() []string {
	return []string{
		"OTEL_EXPORTER_OTLP_CERTIFICATE", "OTEL_EXPORTER_OTLP_TRACES_CERTIFICATE",
		"OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE", "OTEL_EXPORTER_OTLP_TRACES_CLIENT_CERTIFICATE",
		"OTEL_EXPORTER_OTLP_CLIENT_KEY", "OTEL_EXPORTER_OTLP_TRACES_CLIENT_KEY",
	}
}

// KeyFile is a client private key file the trace exporter reads, and the variable that names it.
type KeyFile struct{ Variable, Path string }

// ClientKeyFiles are the client private key files the trace exporter reads, as lookup gives the
// environment: none unless OTEL_TRACES_EXPORTER is otlp, the only exporter autoexport (v0.73.0) builds
// that reads one; "none" and "console" read none. A path is trimmed and a blank one is unset, as the
// exporter reads it (otlpconfig's envconfig.go, v1.48.0). Stdio isolation keeps them from upstream
// processes, and startup refuses one others can read (ADR-0018 §11).
func ClientKeyFiles(lookup func(string) (string, bool)) []KeyFile {
	if v, _ := lookup("OTEL_TRACES_EXPORTER"); v != "otlp" {
		return nil
	}
	var out []KeyFile
	for _, name := range []string{"OTEL_EXPORTER_OTLP_CLIENT_KEY", "OTEL_EXPORTER_OTLP_TRACES_CLIENT_KEY"} {
		if p, _ := lookup(name); strings.TrimSpace(p) != "" {
			out = append(out, KeyFile{Variable: name, Path: strings.TrimSpace(p)})
		}
	}
	return out
}

// errorHandler logs OpenTelemetry's errors, as shownError shows them, in place of its default, which prints them to
// stderr as they are. Through an environment proxy Go misread, an export error quotes the address Go dialled
// from the setting's credentials, so every error then says only envproxy.Cause. collector is the host[:port] the
// exporter is set to send to over HTTP.
func errorHandler(log *slog.Logger, misread bool, collector string) otel.ErrorHandlerFunc {
	return func(err error) {
		if misread {
			log.Warn(tracingError, "error", envproxy.Cause)
			return
		}
		log.Warn(tracingError, "error", shownError(err, collector))
	}
}

// provider is the tracer provider exporting to exp. Building it reads the SDK's settings:
// OTEL_RESOURCE_ATTRIBUTES (twice) and the sampler's.
func provider(exp sdktrace.SpanExporter, version string) (*sdktrace.TracerProvider, error) {
	res, err := resource.Merge(resource.Default(), resource.NewSchemaless(
		semconv.ServiceName("byward"), semconv.ServiceVersion(version)))
	if err != nil {
		return nil, err
	}
	return sdktrace.NewTracerProvider(sdktrace.WithBatcher(exp), sdktrace.WithResource(res)), nil
}

// settingErrors is the error handler while the SDK reads its settings: it logs a fixed text naming
// the setting OpenTelemetry rejected (one it cannot parse, or a sampler ratio out of range), since
// OTel's error quotes the value (part of it for a bad escape), which can be a credential pasted by
// mistake. Resource detection's errors are told apart by type, or for a bad escape by OTel's fixed
// text (since v1.48 it reports one as a plain error); any other is the sampler's, the only other
// setting read then.
func settingErrors(log *slog.Logger) otel.ErrorHandlerFunc {
	return func(err error) {
		setting := "OTEL_TRACES_SAMPLER or OTEL_TRACES_SAMPLER_ARG"
		var escape url.EscapeError
		if errors.Is(err, resource.ErrPartialResource) || errors.As(err, &escape) || strings.Contains(err.Error(), "resource attribute") {
			setting = "OTEL_RESOURCE_ATTRIBUTES"
		}
		log.Warn(tracingError, "error", "invalid "+setting)
	}
}

// otelLog is OpenTelemetry's own logger, in place of its default, which prints to stderr. OTel logs
// the raw value of a setting it cannot parse (a header, often a credential, or an endpoint with its
// userinfo), and the error it logs with it can quote that value too, so only its message, which
// names what it was parsing, reaches the log. Like the default, it passes only OTel's errors, not its
// warnings or below.
type otelLog struct{ log *slog.Logger }

func (otelLog) Init(logr.RuntimeInfo)                 {}
func (otelLog) Enabled(level int) bool                { return level == 0 }
func (l otelLog) Info(_ int, msg string, _ ...any)    { l.log.Warn(tracingError, "error", msg) }
func (l otelLog) Error(_ error, msg string, _ ...any) { l.log.Warn(tracingError, "error", msg) }
func (l otelLog) WithValues(...any) logr.LogSink      { return l }
func (l otelLog) WithName(string) logr.LogSink        { return l }

// knownMethods are the methods a span names as they are: RFC 9110's, PATCH (RFC 5789) and QUERY
// (httpbis-safe-method-w-body), the "known" methods of OpenTelemetry's HTTP semantic conventions. Any other method a client sends is
// recorded as _OTHER, and the span is named HTTP, as the conventions require; it can be a secret,
// such as a token sent as the method (#828), so http.request.method_original, which would hold it,
// is never set.
var knownMethods = map[string]bool{
	http.MethodGet: true, http.MethodHead: true, http.MethodPost: true, http.MethodPut: true, http.MethodDelete: true,
	http.MethodConnect: true, http.MethodOptions: true, http.MethodTrace: true, http.MethodPatch: true, "QUERY": true,
}

// Middleware starts the server span for each request, named by route(r), a fixed set of names. A
// response cut off after its headers records the status it sent and its cause as error.type
// (logging.Observe); only one its upstream broke off is an error.
func Middleware(route func(*http.Request) string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := otel.GetTextMapPropagator().Extract(r.Context(), propagation.HeaderCarrier(r.Header))
		name := route(r)
		method, spanMethod := r.Method, r.Method
		if !knownMethods[method] {
			method, spanMethod = "_OTHER", "HTTP"
		}
		ctx, span := otel.Tracer(instrumentation).Start(ctx, spanMethod+" "+name, trace.WithSpanKind(trace.SpanKindServer),
			trace.WithAttributes(semconv.HTTPRequestMethodKey.String(method), attribute.String("http.route", name)))
		defer span.End()
		logging.Observe(w, r.WithContext(ctx), next, func(status int, cut logging.CutOff) {
			span.SetAttributes(semconv.HTTPResponseStatusCode(status))
			if cut != "" {
				span.SetAttributes(semconv.ErrorTypeKey.String(string(cut)))
			}
			// A client that went away, or the proxy's shutdown, is no failure of the request: its
			// span records why it was cut off but keeps the status unset (#533).
			if status >= 500 || cut == logging.UpstreamAborted {
				span.SetStatus(codes.Error, "")
			}
		})
	})
}

// Inject writes the current trace context into h (toward the upstream). With tracing off the
// propagator is a no-op and h is left as it is.
func Inject(ctx context.Context, h http.Header) {
	otel.GetTextMapPropagator().Inject(ctx, propagation.HeaderCarrier(h))
}
