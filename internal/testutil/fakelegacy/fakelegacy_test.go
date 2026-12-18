package fakelegacy

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/testutil/ssedata"
)

// post sends body to srv in session (none when ""), and returns the response's status and session.
func post(t *testing.T, srv *httptest.Server, session, body string) (int, string) {
	t.Helper()
	r, _ := http.NewRequest(http.MethodPost, srv.URL, strings.NewReader(body))
	if session != "" {
		r.Header.Set("Mcp-Session-Id", session)
	}
	res, err := srv.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	return res.StatusCode, res.Header.Get("Mcp-Session-Id")
}

// get opens a GET in session; the caller closes the body.
func get(t *testing.T, srv *httptest.Server, session string) *http.Response {
	t.Helper()
	r, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
	r.Header.Set("Mcp-Session-Id", session)
	res, err := srv.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

const initialize = `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{}}`

// What a 2025-11-25 server answers outside its sessions: server/discover without a session gets
// 400, a session it does not hold 404, and a request ID used before in the session 400.
func TestItAnswersAsA20251125ServerDoes(t *testing.T) {
	srv := newServer(t, &Upstream{})
	code, session := post(t, srv, "", initialize)
	if code != http.StatusOK || session != "s1" {
		t.Fatalf("initialize: %d, session %q; want 200 and s1", code, session)
	}
	for _, tc := range []struct {
		name, session, body string
		want                int
	}{
		{"server/discover outside a session", "", `{"jsonrpc":"2.0","id":1,"method":"server/discover"}`, http.StatusBadRequest},
		{"a session it does not hold", "s9", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, http.StatusNotFound},
		{"a request ID's first use", "s1", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, http.StatusOK},
		{"the same request ID again", "s1", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, http.StatusBadRequest},
	} {
		if code, _ := post(t, srv, tc.session, tc.body); code != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, code, tc.want)
		}
	}
}

// A GET is 405 without Notices; with it, one stream per session, a second gets 409 as the go-sdk
// answers it, and Notify writes on the session's stream.
func TestItsGETStreamIsOnePerSessionAndCarriesNotify(t *testing.T) {
	res := get(t, newServer(t, &Upstream{}), "s1")
	_ = res.Body.Close()
	if res.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("a GET without Notices: %d, want 405", res.StatusCode)
	}
	f := &Upstream{Notices: make(chan string)}
	srv := newServer(t, f)
	post(t, srv, "", initialize)
	first := get(t, srv, "s1")
	defer func() { _ = first.Body.Close() }()
	if first.StatusCode != http.StatusOK {
		t.Fatalf("the first GET: %d, want 200", first.StatusCode)
	}
	second := get(t, srv, "s1")
	_ = second.Body.Close()
	if second.StatusCode != http.StatusConflict {
		t.Errorf("a second GET in the session: %d, want 409", second.StatusCode)
	}
	if got := f.GETSessions(); !slices.Equal(got, []string{"s1", "s1"}) { // the refused one too: the server's tests read it to see a GET listener's session
		t.Errorf("GET sessions %v, want s1 twice", got)
	}
	f.Notify(t, "s1", `{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}`)
	if data, ok := ssedata.Next(t, ssedata.Read(first.Body), "the notice", 10*time.Second); !ok || !strings.Contains(data, "list_changed") {
		t.Errorf("the stream's event: %q, want the notice", data)
	}
}

func newServer(t *testing.T, f *Upstream) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return srv
}
