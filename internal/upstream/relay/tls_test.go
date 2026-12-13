package relay

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/testutil/fakeupstream"
	"github.com/byward-dev/byward/internal/testutil/testcert"
)

// An upstream that requires a client certificate gets the one WithTLS presents, and the relay trusts
// the upstream only through WithTLS's roots, which replace the system roots (#189).
func TestTheRelayPresentsItsClientCertificateAndTrustsOnlyItsRoots(t *testing.T) {
	now := time.Now()
	serving := testcert.Issue(t, testcert.Options{Hosts: []string{"127.0.0.1"}, Leaf: testcert.Valid(now, 30)})
	client := testcert.Issue(t, testcert.Options{Client: true, Leaf: testcert.Valid(now, 30)})
	servingPair, err := tls.X509KeyPair(serving.Cert, serving.Key)
	if err != nil {
		t.Fatal(err)
	}
	clientPair, err := tls.X509KeyPair(client.Cert, client.Key)
	if err != nil {
		t.Fatal(err)
	}
	present := func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &clientPair, nil }
	otherRoots := x509.NewCertPool()
	otherRoots.AppendCertsFromPEM(testcert.Root(t))

	for _, c := range []struct {
		name   string
		tls    *tls.Config
		status int
	}{
		{"the certificate is presented", &tls.Config{RootCAs: serving.Roots, GetClientCertificate: present}, http.StatusOK},
		{"no client certificate is refused by the upstream", &tls.Config{RootCAs: serving.Roots}, http.StatusBadGateway},
		{"an upstream signed by another CA is refused", &tls.Config{RootCAs: otherRoots, GetClientCertificate: present}, http.StatusBadGateway},
	} {
		t.Run(c.name, func(t *testing.T) {
			up := fakeupstream.NewTLS(&tls.Config{Certificates: []tls.Certificate{servingPair},
				ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: client.Roots})
			t.Cleanup(up.Close)
			proto := make(chan int, 1)
			up.Handler = func(w http.ResponseWriter, r *http.Request) { proto <- r.ProtoMajor }
			u, err := url.Parse(up.URL + "/mcp")
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			New(quiet(), u, WithTLS(c.tls)).ServeHTTP(w, httptest.NewRequest("POST", "/mcp", strings.NewReader("{}")))
			if w.Code != c.status {
				t.Fatalf("status %d, want %d", w.Code, c.status)
			}
			got, ok := up.Last()
			if c.status != http.StatusOK {
				if ok {
					t.Fatalf("the upstream got a request: %+v", got)
				}
				return
			}
			if !ok || got.ClientCert != "CN=Test Leaf" {
				t.Fatalf("the upstream saw client certificate %q, want CN=Test Leaf", got.ClientCert)
			}
			if p := <-proto; p != 2 {
				t.Errorf("HTTP/%d to the upstream, want HTTP/2", p)
			}
		})
	}
}
