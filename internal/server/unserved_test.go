package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/gateway"
)

// A list marks only the names of its own gateway resource's upstream: two gateway resources may each
// have an upstream of the same name, and one's list says nothing of the other's (#1042).
func TestAListMarksOnlyItsOwnResourcesNames(t *testing.T) {
	tracked := func(resource string) *allowedNames {
		return &allowedNames{resource: resource, upstream: "a", kind: gateway.Tools, held: map[string]bool{"x": false}}
	}
	u := &unservedNames{all: []*allowedNames{tracked("g1"), tracked("g2")}}
	u.listed("g1", gateway.Tools, "a", []string{"x"})
	served := httptest.NewRecorder()
	u.ServeHTTP(served, httptest.NewRequest(http.MethodGet, "/doctor/unserved-names", nil))
	want := `{"upstreams":[` +
		`{"resource":"g1","upstream":"a","kind":"tool","listed":true,"allowed":["x"],"unserved":[]},` +
		`{"resource":"g2","upstream":"a","kind":"tool","listed":false,"allowed":["x"],"unserved":["x"]}]}`
	if got := strings.TrimSpace(served.Body.String()); got != want {
		t.Errorf("served %s, want %s", got, want)
	}
}
