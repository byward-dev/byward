package tracing

import (
	"context"
	"crypto/tls"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/contrib/exporters/autoexport"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/byward-dev/byward/internal/testutil/testcert"
)

// L157, ADR-0021 §9: NewExporter refuses each class of OTEL_* value startup refuses (an unknown
// exporter, an OTLP protocol autoexport does not offer, an insecure endpoint with a CA certificate or
// a client certificate and key), deliberately stricter than the OTel specification's warn-and-ignore,
// and builds the rest. With OTEL_TRACES_EXPORTER unset it builds nothing.
func TestNewExporterRefusesWhatStartupRefuses(t *testing.T) {
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, testcert.Root(t), 0o600); err != nil {
		t.Fatal(err)
	}
	const wantsTLS = "asks for TLS, but the OTLP exporter sends to an http:// endpoint in plaintext"
	clientCert, clientKey := testcert.Issue(t, testcert.Options{Hosts: []string{"byward.example.com"}, Leaf: testcert.Valid(time.Now(), 90)}).Write(t, t.TempDir())
	for _, tc := range []struct {
		name    string
		env     map[string]string
		refused string // "" when built; else the error text: byward's own (wantsTLS), or autoexport's or otlptracehttp's, which a dependency update may reword
	}{
		{"an unknown exporter", map[string]string{"OTEL_TRACES_EXPORTER": "jaeger"}, "unknown exporter"},
		{"a list of exporters", map[string]string{"OTEL_TRACES_EXPORTER": "otlp,console"}, "unknown exporter"},
		{"an unknown OTLP protocol", map[string]string{"OTEL_TRACES_EXPORTER": "otlp", "OTEL_EXPORTER_OTLP_PROTOCOL": "http/json"}, "invalid OTLP protocol"},
		{"an unknown traces protocol", map[string]string{"OTEL_TRACES_EXPORTER": "otlp", "OTEL_EXPORTER_OTLP_TRACES_PROTOCOL": "udp"}, "invalid OTLP protocol"},
		{"an http:// endpoint with a CA certificate", map[string]string{"OTEL_TRACES_EXPORTER": "otlp", "OTEL_EXPORTER_OTLP_PROTOCOL": "http/protobuf",
			"OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:4318", "OTEL_EXPORTER_OTLP_CERTIFICATE": ca}, "insecure HTTP endpoint cannot use TLS client configuration"},
		// No endpoint scheme decides, so the insecure setting applies; an https:// one wins over it and
		// is built (TestAnHTTPSEndpointMadeInsecureStillExportsOverTLSWithItsCA).
		{"the default endpoint made insecure, with a CA certificate", map[string]string{"OTEL_TRACES_EXPORTER": "otlp",
			"OTEL_EXPORTER_OTLP_INSECURE": "true", "OTEL_EXPORTER_OTLP_CERTIFICATE": ca}, "insecure HTTP endpoint cannot use TLS client configuration"},
		{"the default endpoint made insecure for traces, with a traces CA certificate", map[string]string{"OTEL_TRACES_EXPORTER": "otlp",
			"OTEL_EXPORTER_OTLP_TRACES_INSECURE": "true", "OTEL_EXPORTER_OTLP_TRACES_CERTIFICATE": ca}, "insecure HTTP endpoint cannot use TLS client configuration"},
		{"the traces protocol wins over the general one", map[string]string{"OTEL_TRACES_EXPORTER": "otlp", "OTEL_EXPORTER_OTLP_PROTOCOL": "udp",
			"OTEL_EXPORTER_OTLP_TRACES_PROTOCOL": "grpc"}, ""},
		// Each client key variable is read: the pair it completes refuses an http:// endpoint (#846).
		{"an http:// endpoint with a client certificate and key", map[string]string{"OTEL_TRACES_EXPORTER": "otlp", "OTEL_EXPORTER_OTLP_PROTOCOL": "http/protobuf",
			"OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:4318", "OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE": clientCert, "OTEL_EXPORTER_OTLP_CLIENT_KEY": clientKey},
			"insecure HTTP endpoint cannot use TLS client configuration"},
		{"an http:// traces endpoint with a traces client certificate and key", map[string]string{"OTEL_TRACES_EXPORTER": "otlp", "OTEL_EXPORTER_OTLP_PROTOCOL": "http/protobuf",
			"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": "http://127.0.0.1:4318", "OTEL_EXPORTER_OTLP_TRACES_CLIENT_CERTIFICATE": clientCert,
			"OTEL_EXPORTER_OTLP_TRACES_CLIENT_KEY": clientKey}, "insecure HTTP endpoint cannot use TLS client configuration"},
		// An http:// endpoint whose insecure setting is not "true" asked for TLS: the exporter (v1.48.0)
		// lets the scheme win and sends in plaintext, where v1.47.0 used TLS, so byward refuses it (#1143).
		{"an http:// endpoint with insecure false", map[string]string{"OTEL_TRACES_EXPORTER": "otlp",
			"OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:4318", "OTEL_EXPORTER_OTLP_INSECURE": "false"}, wantsTLS},
		{"an http:// traces endpoint with traces insecure false", map[string]string{"OTEL_TRACES_EXPORTER": "otlp",
			"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": "http://127.0.0.1:4318", "OTEL_EXPORTER_OTLP_TRACES_INSECURE": "false"}, wantsTLS},
		{"an http:// endpoint over gRPC with insecure false", map[string]string{"OTEL_TRACES_EXPORTER": "otlp", "OTEL_EXPORTER_OTLP_PROTOCOL": "grpc",
			"OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:4317", "OTEL_EXPORTER_OTLP_INSECURE": "false"}, wantsTLS},
		{"an http:// endpoint with insecure false and a CA certificate", map[string]string{"OTEL_TRACES_EXPORTER": "otlp",
			"OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:4318", "OTEL_EXPORTER_OTLP_INSECURE": "false", "OTEL_EXPORTER_OTLP_CERTIFICATE": ca}, wantsTLS},
		{"an HTTP:// endpoint with insecure set to anything but true", map[string]string{"OTEL_TRACES_EXPORTER": "otlp",
			"OTEL_EXPORTER_OTLP_ENDPOINT": " HTTP://127.0.0.1:4318 ", "OTEL_EXPORTER_OTLP_INSECURE": " 0 "}, wantsTLS},
		{"an http:// traces endpoint over an https:// one, with insecure false", map[string]string{"OTEL_TRACES_EXPORTER": "otlp",
			"OTEL_EXPORTER_OTLP_ENDPOINT": "https://127.0.0.1:4318", "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": "http://127.0.0.1:4318",
			"OTEL_EXPORTER_OTLP_INSECURE": "false"}, wantsTLS},
		{"an http:// endpoint", map[string]string{"OTEL_TRACES_EXPORTER": "otlp", "OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:4318"}, ""},
		{"an http:// endpoint made insecure", map[string]string{"OTEL_TRACES_EXPORTER": "otlp",
			"OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:4318", "OTEL_EXPORTER_OTLP_INSECURE": " TRUE "}, ""},
		{"traces insecure true over a general false, on an http:// endpoint", map[string]string{"OTEL_TRACES_EXPORTER": "otlp",
			"OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:4318", "OTEL_EXPORTER_OTLP_INSECURE": "false", "OTEL_EXPORTER_OTLP_TRACES_INSECURE": "true"}, ""},
		{"an https:// traces endpoint over an http:// one, with insecure false", map[string]string{"OTEL_TRACES_EXPORTER": "otlp",
			"OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:4318", "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": "https://127.0.0.1:4318",
			"OTEL_EXPORTER_OTLP_INSECURE": "false"}, ""},
		{"an http:// endpoint with insecure false, under a traces endpoint that does not parse", map[string]string{"OTEL_TRACES_EXPORTER": "otlp",
			"OTEL_EXPORTER_OTLP_ENDPOINT": "http://user:s3cret@127.0.0.1:4318", "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": "127.0.0.1:4318",
			"OTEL_EXPORTER_OTLP_INSECURE": "false"}, wantsTLS},
		{"console, with an http:// endpoint and insecure false", map[string]string{"OTEL_TRACES_EXPORTER": "console",
			"OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:4318", "OTEL_EXPORTER_OTLP_INSECURE": "false"}, ""},
		{"none", map[string]string{"OTEL_TRACES_EXPORTER": "none"}, ""},
		{"console", map[string]string{"OTEL_TRACES_EXPORTER": "console"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearOTELEnv(t)
			restoreGlobals(t)
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			exp, err := NewExporter(context.Background(), os.Getenv, slog.New(slog.DiscardHandler))
			if tc.refused != "" {
				if err == nil || !strings.Contains(err.Error(), tc.refused) {
					t.Fatalf("NewExporter = %v; want it refused: %q", err, tc.refused)
				}
				for k, v := range tc.env {
					if tc.refused == wantsTLS && strings.Contains(err.Error(), v) {
						t.Fatalf("NewExporter = %v; it prints the value of %s", err, k)
					}
				}
				return
			}
			if err != nil || exp == nil {
				t.Fatalf("NewExporter = %v, %v; want an exporter", exp, err)
			}
			if err := exp.Shutdown(context.Background()); err != nil {
				t.Fatalf("Shutdown: %v", err)
			}
		})
	}
	t.Run("unset", func(t *testing.T) {
		clearOTELEnv(t)
		restoreGlobals(t)
		if exp, err := NewExporter(context.Background(), os.Getenv, slog.New(slog.DiscardHandler)); exp != nil || err != nil {
			t.Fatalf("NewExporter with OTEL_TRACES_EXPORTER unset = %v, %v; want nothing built", exp, err)
		}
	})
}

// check --offline builds the exporter and shuts it down (L157): over either OTLP protocol, that
// opens no connection to the endpoint.
func TestNewExporterConnectsToNothing(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	for _, protocol := range []string{"http/protobuf", "grpc"} {
		t.Run(protocol, func(t *testing.T) {
			clearOTELEnv(t)
			restoreGlobals(t)
			t.Setenv("OTEL_TRACES_EXPORTER", "otlp")
			t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", protocol)
			t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://"+ln.Addr().String())
			exp, err := NewExporter(context.Background(), os.Getenv, slog.New(slog.DiscardHandler))
			if err != nil || exp == nil || autoexport.IsNoneSpanExporter(exp) {
				t.Fatalf("NewExporter = %v, %v; want an OTLP exporter", exp, err)
			}
			time.Sleep(100 * time.Millisecond) // a connect the build started in the background lands while the listener is open
			if err := exp.Shutdown(context.Background()); err != nil {
				t.Fatalf("Shutdown: %v", err)
			}
		})
	}
	// Count every connection in the backlog, before closing the listener would discard one the
	// kernel completed but nothing accepted yet.
	if err := ln.(*net.TCPListener).SetDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	n := 0
	for {
		c, err := ln.Accept()
		if err != nil {
			break
		}
		n++
		_ = c.Close()
	}
	if n != 0 {
		t.Fatalf("building and shutting down the exporter opened %d connections, want none", n)
	}
}

// Since otlptracehttp v1.48.0 (opentelemetry-go #9273) an https:// endpoint wins over
// OTEL_EXPORTER_OTLP_[TRACES_]INSECURE=true: the exporter keeps TLS and verifies the collector
// against the CA certificate, where v1.47.0 refused a CA beside the insecure setting and, without
// one, sent plaintext to the https:// endpoint. So NewExporter builds it: nothing goes out in clear
// (#1143). Without the CA the same export fails, so the CA is what it trusts.
func TestAnHTTPSEndpointMadeInsecureStillExportsOverTLSWithItsCA(t *testing.T) {
	bundle := testcert.Issue(t, testcert.Options{Hosts: []string{"127.0.0.1"}, Leaf: testcert.Valid(time.Now(), 90)})
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, bundle.RootPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	var overTLS atomic.Int32 // a plaintext request gets net/http's 400 and never reaches the handler
	collector := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && r.Method == http.MethodPost {
			overTLS.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	collector.TLS = &tls.Config{Certificates: []tls.Certificate{bundle.Pair(t)}}
	collector.Config.ErrorLog = log.New(io.Discard, "", 0) // the no-CA row's failed handshake
	collector.StartTLS()
	defer collector.Close()
	for _, tc := range []struct {
		name     string
		env      map[string]string
		exported bool
	}{
		{"the general endpoint, insecure and CA", map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": collector.URL,
			"OTEL_EXPORTER_OTLP_INSECURE": "true", "OTEL_EXPORTER_OTLP_CERTIFICATE": ca}, true},
		{"the traces endpoint, insecure and CA", map[string]string{"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": collector.URL + "/v1/traces",
			"OTEL_EXPORTER_OTLP_TRACES_INSECURE": "true", "OTEL_EXPORTER_OTLP_TRACES_CERTIFICATE": ca}, true},
		{"the general endpoint, insecure, no CA", map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": collector.URL,
			"OTEL_EXPORTER_OTLP_INSECURE": "true"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearOTELEnv(t)
			restoreGlobals(t)
			t.Setenv("OTEL_TRACES_EXPORTER", "otlp")
			t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf")
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			exp, err := NewExporter(context.Background(), os.Getenv, slog.New(slog.DiscardHandler))
			if err != nil || exp == nil {
				t.Fatalf("NewExporter = %v, %v; want an exporter", exp, err)
			}
			defer func() { _ = exp.Shutdown(context.Background()) }()
			before := overTLS.Load()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			err = exp.ExportSpans(ctx, tracetest.SpanStubs{{Name: "span"}}.Snapshots())
			if got := overTLS.Load() > before && err == nil; got != tc.exported {
				t.Fatalf("export over TLS = %v (err %v), want %v", got, err, tc.exported)
			}
			if !tc.exported && (err == nil || !strings.Contains(err.Error(), "tls: failed to verify certificate")) {
				t.Fatalf("export = %v; want the TLS handshake to refuse the collector's certificate, not a plaintext request", err)
			}
		})
	}
}
