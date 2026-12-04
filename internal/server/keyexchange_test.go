package server

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/ssrfguard"
	"github.com/byward-dev/byward/internal/testutil/testcert"
)

// hybridGroups are the hybrid post-quantum key exchanges Go's crypto/tls enables by default:
// X25519MLKEM768 from Go 1.24 (GODEBUG tlsmlkem=0 turns it off), the other two from Go 1.26
// (tlsmlkem=0 or tlssecpmlkem=0 turn them off).
var hybridGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}

// byward's TLS listener agrees each hybrid post-quantum key exchange with a client that offers only
// that one (#777), so a CurvePreferences or a GODEBUG setting that drops it fails here.
func TestTheTLSListenerAgreesEachHybridPostQuantumKeyExchange(t *testing.T) {
	cert := testcert.Issue(t, testcert.Options{Hosts: []string{"mcp.example.com"}, Leaf: testcert.Valid(time.Now(), 90)})
	l := tlsServer(t, cert, tlsModes[0].load)
	for _, group := range hybridGroups {
		t.Run(group.String(), func(t *testing.T) {
			c, err := tls.Dial("tcp", l.addr, &tls.Config{RootCAs: cert.Roots, ServerName: "mcp.example.com", MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{group}})
			if err != nil {
				t.Fatalf("a client offering only %v: %v", group, err)
			}
			defer func() { _ = c.Close() }()
			if got := c.ConnectionState().CurveID; got != group {
				t.Fatalf("agreed %v, want %v", got, group)
			}
		})
	}
}

// The serving proxy's outbound clients agree each hybrid post-quantum key exchange with a server
// that allows only that one (#777): the relay to an https upstream, the IdP client as the IdP
// adapters get it (idp.NewFetcher(nil)), and the SSRF guard, which fetches client metadata
// documents (CIMD). No client trusts the server's certificate, so each one ends the handshake with
// a bad_certificate alert. In TLS 1.3 the certificate arrives encrypted
// under the agreed key, so that alert shows the key exchange was agreed; a client that does not
// offer the group fails before it, at the key exchange.
func TestTheRelayTheIdPClientAndTheSSRFGuardAgreeEachHybridPostQuantumKeyExchange(t *testing.T) {
	clients := []struct {
		name    string
		connect func(t *testing.T, addr string)
	}{
		{"relay", func(t *testing.T, addr string) {
			s := started(t, loadNoAuthConfig(t, "https://"+addr+"/mcp"), discard)
			w := httptest.NewRecorder()
			s.Public.Handler.ServeHTTP(w, walkRequest("http://127.0.0.1:8080/mcp", nil))
		}},
		{"IdP client", func(t *testing.T, addr string) {
			if res, err := idp.NewFetcher(nil).Client.Get("https://" + addr + "/.well-known/openid-configuration"); err == nil {
				_ = res.Body.Close()
			}
		}},
		{"SSRF guard", func(t *testing.T, addr string) {
			dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			}
			_, _ = ssrfguard.New(ssrfguard.Config{Dial: dial}).Get(context.Background(), "https://client.example/metadata.json", 1<<10)
		}},
	}
	for _, c := range clients {
		for _, group := range hybridGroups {
			t.Run(c.name+"/"+group.String(), func(t *testing.T) {
				addr, handshake := onlyKeyExchange(t, group)
				c.connect(t, addr)
				select {
				case err := <-handshake:
					var op *net.OpError
					if !errors.As(err, &op) || op.Op != "remote error" || op.Err.Error() != "tls: bad certificate" {
						t.Fatalf("the server allowing only %v: handshake %v; want the client's bad_certificate alert, after the key exchange", group, err)
					}
				case <-time.After(10 * time.Second):
					t.Fatal("the client made no handshake")
				}
			})
		}
	}
}

// onlyKeyExchange runs a TLS 1.3 server that allows only group, with a certificate no client trusts,
// and returns its address and the result of its first handshake.
func onlyKeyExchange(t *testing.T, group tls.CurveID) (string, <-chan error) {
	t.Helper()
	// As clientdocs' certificate turns a testcert bundle into a pair (second copy).
	b := testcert.Issue(t, testcert.Options{Hosts: []string{"127.0.0.1"}, Leaf: testcert.Valid(time.Now(), 90)})
	pair, err := tls.X509KeyPair(b.Cert, b.Key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{group}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	handshake := make(chan error, 1)
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			err = tls.Server(c, cfg).HandshakeContext(ctx)
			cancel()
			_ = c.Close()
			select {
			case handshake <- err:
			default: // a client's retry: the first handshake is the one judged
			}
		}
	})
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return ln.Addr().String(), handshake
}
