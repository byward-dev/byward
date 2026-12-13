package gateway

import (
	"bytes"
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
)

// SPIKE (#907): ADR-0036 §§10, 22, 23.

// matching is the trivial test add-on (§22): its one method lists the caller's tools whose name
// holds params.text.
type matching struct{}

func (matching) Methods() []string { return []string{"spike/tools-matching"} }

func (matching) Serve(_ string, params json.RawMessage, tools []json.RawMessage) (json.RawMessage, error) {
	var p struct{ Text string }
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, err
	}
	out := []json.RawMessage{}
	for _, def := range tools {
		var d struct{ Name string }
		_ = json.Unmarshal(def, &d)
		if strings.Contains(d.Name, p.Text) {
			out = append(out, def)
		}
	}
	return json.Marshal(map[string]any{"tools": out})
}

// addOns are every add-on the gateway offers; the spike has only the test one.
var addOns = []AddOn{matching{}}

// toolDefs are the tool definitions of an answer, as raw JSON.
func toolDefs(t *testing.T, body string) []json.RawMessage {
	t.Helper()
	var m struct {
		Result struct{ Tools []json.RawMessage }
	}
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatalf("not an answer with tools: %s", body)
	}
	return m.Result.Tools
}

// ADR-0036 §22: every add-on's output is a subset of the caller's tools/list, with identical
// definitions, whatever it is asked: a refused tool never reaches it, nor a left-out upstream's last
// good list, which resolves calls only (§5).
func TestEveryAddOnsOutputIsASubsetOfTheCallersListWithIdenticalDefinitions(t *testing.T) {
	a, b := &modernUpstream{tools: fixed("forecast", "alerts", "secret")}, &modernUpstream{tools: fixed("radar")}
	h := served(New(Config{Upstreams: []Upstream{{"weather", a}, {"maps", b}}, AddOns: addOns,
		Visible: func(_ *http.Request, _, tool string) bool { return tool != "secret" }}))
	modernCall(t, h, "alice", "tools/list", nil) // maps' good list, kept for calls
	b.down.Store(true)
	_, body := modernCall(t, h, "alice", "tools/list", nil)
	list := toolDefs(t, body)
	for _, add := range addOns {
		for _, method := range add.Methods() {
			for _, text := range []string{"", "fore", "secret", "weather_", "nothing"} {
				_, out := modernCall(t, h, "alice", method, map[string]any{"text": text})
				for _, def := range toolDefs(t, out) {
					if !slices.ContainsFunc(list, func(l json.RawMessage) bool { return bytes.Equal(l, def) }) {
						t.Errorf("%s(%q) gave %s, which is not in tools/list byte for byte", method, text, def)
					}
				}
				if strings.Contains(out, "weather_secret") || strings.Contains(out, "maps_radar") {
					t.Errorf("%s(%q) reached a refused tool or a left-out upstream's: %s", method, text, out)
				}
			}
		}
	}
	if _, out := modernCall(t, h, "alice", "spike/tools-matching", map[string]any{"text": "fore"}); len(toolDefs(t, out)) != 1 {
		t.Errorf("the test add-on found %s, want weather_forecast alone", out) // a control: the subset is not empty by accident
	}
}

// ADR-0036 §23: a prefixed name over 64 characters, a tool group's limit, is warned about once per
// upstream and tool, however many lists hold it; it stays listed. 64 is not over.
func TestANameOverTheGroupLimitIsWarnedAboutOnceAndStaysListed(t *testing.T) {
	at64, at65 := strings.Repeat("x", 64-len("a_")), strings.Repeat("y", 65-len("a_"))
	var warned []string
	h := served(New(Config{Upstreams: []Upstream{{"a", &modernUpstream{tools: fixed(at64, at65)}}},
		LongName: func(_ *http.Request, up, tool string) { warned = append(warned, up+"_"+tool) }}))
	for range 2 {
		for _, user := range []string{"alice", "bob"} {
			if _, body := modernCall(t, h, user, "tools/list", nil); len(must(listed(t, body))) != 2 {
				t.Fatalf("%s's list: %s, want both tools", user, body)
			}
		}
	}
	if !slices.Equal(warned, []string{"a_" + at65}) {
		t.Errorf("warned about %v, want only the 65-character name, once", warned)
	}
}

// ADR-0036 §10's registry walk: every field of Gateway and conn that holds state across requests
// (a map, a cache or a sync.Map) is declared in ReplicaLocal, and every declaration names such a
// field, and says how gateway mode stays right on several replicas with it: no state the gateway
// keeps on one replica goes unanswered when the PostgreSQL store runs it on several (phase 5).
func TestEveryReplicaLocalFieldIsDeclared(t *testing.T) {
	stateful := func(f reflect.StructField) bool {
		k := f.Type.Kind()
		return k == reflect.Map || f.Type == reflect.TypeFor[*listCache]() || f.Type == reflect.TypeFor[sync.Map]()
	}
	found := map[string]bool{}
	for _, typ := range []reflect.Type{reflect.TypeFor[Gateway](), reflect.TypeFor[conn]()} {
		for f := range typ.Fields() {
			if !stateful(f) {
				continue
			}
			key := typ.Name() + "." + f.Name
			found[key] = true
			if l := ReplicaLocal[key]; l.Holds == "" || l.Across == "" {
				t.Errorf("%s keeps state across requests but is not declared in ReplicaLocal with how it stays right on several replicas", key)
			}
		}
	}
	for key := range ReplicaLocal {
		if !found[key] {
			t.Errorf("ReplicaLocal declares %s, which is no stateful field", key)
		}
	}
}
