package mcpstream

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"
)

// Each priming event has empty data and an ID never given before, from which the upstream's own ID comes back.
func TestAPrimingEventsIDIsNewAndCarriesTheUpstreamsID(t *testing.T) {
	form := regexp.MustCompile(`^id: (byw_ev_[A-Z2-7]{26}(?:\.[A-Za-z0-9_-]+)?)\ndata: \n\n$`)
	seen := map[string]bool{}
	for _, up := range []string{"", "", "7", "7", "a.b_c-d", "stream/1 é\t+=", "byw_ev_X"} {
		m := form.FindSubmatch(PrimingEvent(up))
		if m == nil {
			t.Fatalf("event %q for %q", PrimingEvent(up), up)
		}
		id := string(m[1])
		if seen[id] {
			t.Errorf("ID %q given twice", id)
		}
		seen[id] = true
		if got := UpstreamEventID(id); got != up {
			t.Errorf("%q carries %q, want %q", id, got, up)
		}
	}
}

func TestOnlyBywardsOwnEventIDIsTakenApart(t *testing.T) {
	for id, want := range map[string]string{
		"":                     "",
		"42":                   "42",
		"x.NDI":                "x.NDI",
		"byw_ev_X.NDI":         "42",
		"byw_ev_X":             "",
		"byw_ev_X.":            "",
		"byw_ev_X.%%":          "", // not base64url
		"byw_ev_X.YQ0KYjogYw":  "", // "a\r\nb: c": no header value
		"byw_ev_X.YQBi":        "", // "a\x00b"
		"byw_ev_X.YX9i":        "", // "a\x7fb"
		"byw_ev_X.YQli":        "a\tb",
		"byw_EV_X.NDI":         "byw_EV_X.NDI",
		"other byw_ev_X.NDI":   "other byw_ev_X.NDI",
		"byw_ev_X.Ynl3X2V2X1k": "byw_ev_Y", // an upstream that is a byward too
	} {
		if got := UpstreamEventID(id); got != want {
			t.Errorf("%q: %q, want %q", id, got, want)
		}
	}
}

func TestOnlyA20251125GETIsPrimable(t *testing.T) {
	for _, c := range []struct {
		method, version string
		want            bool
	}{
		{http.MethodGet, "2025-11-25", true},
		{http.MethodPost, "2025-11-25", false},
		{http.MethodGet, "2025-06-18", false},
		{http.MethodGet, "2025-03-26", false},
		{http.MethodGet, "2026-07-28", false},
		{http.MethodGet, "", false},
	} {
		r := httptest.NewRequest(c.method, "/mcp", nil)
		if c.version != "" {
			r.Header.Set("MCP-Protocol-Version", c.version)
		}
		if got := Primable(r); got != c.want {
			t.Errorf("%s with %q: %v, want %v", c.method, c.version, got, c.want)
		}
	}
}

func TestPrimeWritesOnePrimingEventAndFlushesIt(t *testing.T) {
	w := &failingWriter{header: http.Header{}}
	s := Start(context.Background(), w)
	if err := s.Prime(); err != nil || !regexp.MustCompile(`^id: byw_ev_[A-Z2-7]{26}\ndata: \n\n$`).Match(w.body.Bytes()) {
		t.Fatalf("wrote %q, %v", w.body.Bytes(), err)
	}
}
