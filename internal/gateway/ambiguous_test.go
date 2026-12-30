package gateway

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/mcpsession"
	"github.com/byward-dev/byward/internal/testutil/fakeclock"
	"github.com/byward-dev/byward/internal/testutil/fakelegacy"
)

// twoWays are the ways the JSON member key: value is given beside other: twice, and with one of the two in another
// case, before it or after it. JSON readers differ on which of the two counts.
func twoWays(key, value, other string) map[string]string {
	variant := strings.ToUpper(key)
	return map[string]string{
		"twice":                    `"` + key + `":` + value + `,"` + key + `":` + other,
		"in another case after it": `"` + key + `":` + value + `,"` + variant + `":` + other,
		"in another case first":    `"` + variant + `":` + other + `,"` + key + `":` + value,
	}
}

// wantAmbiguous fails t unless w is the gateway's refusal of an ambiguous message with the JSON ID id:
// null for a top-level key given twice, which mcpmessage.Parse refuses before it reads an ID.
func wantAmbiguous(t *testing.T, w *httptest.ResponseRecorder, id string) {
	t.Helper()
	var out struct {
		ID    json.RawMessage
		Error struct {
			Code    int
			Message string
		}
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusBadRequest || string(out.ID) != id ||
		out.Error.Code != -32600 || !strings.Contains(out.Error.Message, "ambiguous") {
		t.Errorf("%d %s, want 400 and -32600, an ambiguous message, for ID %s", w.Code, w.Body, id)
	}
}

// #1299, ADR-0036 §4: a request that gives a key byward decides on twice, or in another case, is
// refused before any upstream gets it, whichever protocol version its client speaks: the upstream
// could read another value than the one byward decided on.
func TestARequestWithADecidedKeyGivenTwoWaysReachesNoUpstream(t *testing.T) {
	up := &fakeUpstream{name: "a", tools: []string{"x", "z"}, prompts: []string{"x", "z"}, uris: []string{"file:///x", "file:///z"}}
	// one upstream: which upstream a name is of plays no part in the refusal.
	g, _ := legacyGateway(t, legacyRing(t), time.Now, up)
	var read []string // the audit record's method and name, told before the refusal
	g.c.Read = func(_ *http.Request, method, name string) { read = append(read, method+" "+name) }
	sid := initialized(t, g, "tid:oid")
	for _, k := range []*Kind{Tools, Prompts, Resources} { // so a call below would go straight to the upstream
		legacyPost(g, "tid:oid", sid, `{"jsonrpc":"2.0","id":1,"method":"`+k.list+`","params":{}}`)
	}
	for _, c := range []struct{ method, rest, key, value, other string }{
		{"tools/call", `"arguments":{}`, "name", `"a_x"`, `"z"`},
		{"prompts/get", `"arguments":{}`, "name", `"a_x"`, `"z"`},
		{"resources/read", `"x":1`, "uri", `"a+file:///x"`, `"file:///z"`},
		{"tools/list", `"x":1`, "cursor", `"1"`, `"2"`},
		{"tools/call", `"name":"a_x"`, "requestState", `"s"`, `"t"`},
		{"tools/call", `"name":"a_x"`, "inputResponses", `{}`, `{"elicitation":{}}`},
	} {
		for way, members := range twoWays(c.key, c.value, c.other) {
			t.Run(c.method+" "+c.key+" "+way, func(t *testing.T) {
				before := up.asked()
				read = nil
				wantAmbiguous(t, legacyPost(g, "tid:oid", sid, `{"jsonrpc":"2.0","id":3,"method":"`+c.method+`","params":{`+c.rest+`,`+members+`}}`), "3")
				wantAmbiguous(t, postMeta(g, caller("tid:oid"), meta, c.method, c.rest+`,`+members), "7")
				if n := up.asked() - before; n != 0 {
					t.Errorf("the upstream got %d requests, want none", n)
				}
				if len(read) != 2 || !strings.HasPrefix(read[0], c.method+" ") || read[1] != read[0] {
					t.Errorf("read for the audit %q, want each client's %s", read, c.method)
				}
			})
		}
	}
	for way, members := range twoWays("params", `{"name":"a_x"}`, `{"name":"z"}`) {
		t.Run("params "+way, func(t *testing.T) {
			before, id := up.asked(), "3"
			if way == "twice" {
				id = "null"
			}
			wantAmbiguous(t, legacyPost(g, "tid:oid", sid, `{"jsonrpc":"2.0","id":3,"method":"tools/call",`+members+`}`), id)
			if n := up.asked() - before; n != 0 {
				t.Errorf("the upstream got %d requests, want none", n)
			}
		})
	}
	for way, members := range twoWays("_meta", `{"progressToken":1}`, `{"progressToken":2}`) {
		t.Run("a 2025-11-25 client's _meta "+way, func(t *testing.T) {
			wantAmbiguous(t, legacyPost(g, "tid:oid", sid, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"a_x",`+members+`}}`), "3")
		})
	}
	for way, members := range twoWays("form", `{}`, `null`) {
		t.Run("a 2026-07-28 client's form elicitation "+way, func(t *testing.T) {
			wantAmbiguous(t, postMeta(g, caller("tid:oid"), meta, "tools/call", `"name":"a_x"`, elicits(`{`+members+`}`)), "7")
		})
	}
}

// A key byward decides nothing on is the upstream's to read: a repeated one, and a tool's arguments
// whatever their keys, are no reason to refuse. (In a 2026-07-28 call the mirrored-header check, which is
// Locate's, still refuses a key repeated beside the name.)
func TestKeysTheGatewayDoesNotDecideOnPassOnHoweverGiven(t *testing.T) {
	up := &fakeUpstream{name: "a", tools: []string{"x"}}
	// one upstream: which upstream the call goes to plays no part.
	g, _ := legacyGateway(t, legacyRing(t), time.Now, up)
	const params, want = `"name":"a_x","other":1,"Other":2,"arguments":{"name":1,"Name":2,"name":3}`, `{\"name\":1,\"Name\":2,\"name\":3}`
	for version, w := range map[string]*httptest.ResponseRecorder{
		LegacyVersion: legacyPost(g, "tid:oid", initialized(t, g, "tid:oid"), `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"other":3,`+params+`}}`),
		Version:       postMeta(g, caller("tid:oid"), meta, "tools/call", params),
	} {
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), want) {
			t.Errorf("a %s client's call: %d %s, want the upstream to get the arguments as given", version, w.Code, w.Body)
		}
	}
}

// What a 2025-11-25 client declares at initialize decides which of an upstream's requests it is sent
// (§3): declared two ways, it opens no session.
func TestAnInitializeThatDeclaresElicitationTwoWaysOpensNoSession(t *testing.T) {
	// one upstream: it is never reached.
	g, _ := legacyGateway(t, legacyRing(t), time.Now, &fakeUpstream{name: "a", tools: []string{"x"}})
	for _, c := range []struct{ key, format string }{
		{"capabilities", `KEY`},
		{"elicitation", `"capabilities":{KEY}`},
		{"form", `"capabilities":{"elicitation":{KEY}}`},
		{"url", `"capabilities":{"elicitation":{KEY}}`},
	} {
		for way, members := range twoWays(c.key, `{}`, `null`) {
			t.Run(c.key+" "+way, func(t *testing.T) {
				w := legacyPost(g, "tid:oid", "", strings.Replace(initializeBody, `"capabilities":{"elicitation":{}}`, strings.Replace(c.format, "KEY", members, 1), 1))
				wantAmbiguous(t, w, "0")
				if sid := w.Header().Get(mcpsession.Header); sid != "" {
					t.Errorf("it opened session %q", sid)
				}
			})
		}
	}
}

// A 2025-11-25 client's answer to an upstream's request, with its result or error given two ways, is
// not passed on. Its ID is the upstream's request's, so the refusal names none.
func TestAClientsAnswerGivenTwoWaysReachesNoUpstream(t *testing.T) {
	l := &fakelegacy.Upstream{}
	g := sealingGateway(t, legacyRing(t), fakeclock.New(time.Now()), l)
	sid := initialized(t, g, "tid:oid")
	for key, values := range map[string][2]string{
		"result": {`{"action":"decline"}`, `{"action":"accept"}`},
		"error":  {`{"code":1,"message":"m"}`, `{"code":2,"message":"n"}`},
	} {
		for way, members := range twoWays(key, values[0], values[1]) {
			t.Run(key+" "+way, func(t *testing.T) {
				before := len(l.Answered())
				wantAmbiguous(t, legacyPost(g, "tid:oid", sid, `{"jsonrpc":"2.0","id":"l.Nw",`+members+`}`), "null")
				if got := l.Answered()[before:]; len(got) != 0 {
					t.Errorf("the upstream got %q, want nothing", got)
				}
			})
		}
	}
}

// A 2025-11-25 upstream's request during a call, with a key byward decides on given two ways, never
// reaches the client, on its stream or as a parked call's input request: the client could read
// sampling, or a mode it never declared, where byward read a form elicitation. The upstream gets
// -32600, and the refusal is told, without a method, since that too may be one of two.
func TestAnUpstreamsRequestWithADecidedKeyGivenTwoWaysNeverReachesTheClient(t *testing.T) {
	type ask struct{ name, id, raw string }
	var asks []ask
	for way, members := range twoWays("method", `"elicitation/create"`, `"sampling/createMessage"`) {
		asks = append(asks, ask{"method " + way, `7`, `{"jsonrpc":"2.0","id":7,` + members + `,"params":{"message":"m"}}`})
	}
	for way, members := range twoWays("mode", `"form"`, `"url"`) {
		asks = append(asks, ask{"mode " + way, `7`, `{"jsonrpc":"2.0","id":7,"method":"elicitation/create","params":{"message":"m",` + members + `}}`})
	}
	for way, members := range twoWays("params", `{"message":"m"}`, `{"mode":"url"}`) {
		asks = append(asks, ask{"params " + way, `7`, `{"jsonrpc":"2.0","id":7,"method":"elicitation/create",` + members + `}`})
	}
	for way, members := range twoWays("id", `7`, `7`) {
		asks = append(asks, ask{"id " + way, `7`, `{"jsonrpc":"2.0",` + members + `,"method":"elicitation/create","params":{"message":"m"}}`})
	}
	for _, a := range asks {
		t.Run(a.name, func(t *testing.T) {
			clock := fakeclock.New(time.Now())
			upstream := func() *fakelegacy.Upstream {
				return &fakelegacy.Upstream{Ask: "elicitation/create", AskID: a.id, RawAsk: a.raw, WithinCall: WithinCall}
			}
			inSlot := func(l *fakelegacy.Upstream) { // else a busy upstream's slots could refuse the refusal
				t.Helper()
				l.Lock()
				defer l.Unlock()
				if l.Outside != 0 {
					t.Errorf("%d refusals sent outside the call's own in-flight slot, want none", l.Outside)
				}
			}
			told := []string{"l  ambiguous"}

			l := upstream()
			g, ev := sealingGatewayEvents(t, legacyRing(t), clock, l)
			sid := legacyPost(g, "tid:oid", "", initializeDeclaring(`{"elicitation":{"form":{}},"sampling":{},"roots":{}}`)).Header().Get(mcpsession.Header)
			w := <-askedCall(g, "tid:oid", sid)
			if ct := w.Header().Get("Content-Type"); ct != "application/json" {
				t.Fatalf("a 2025-11-25 client's call is answered in %q: %s; want no stream, nothing relayed", ct, w.Body)
			}
			if text := answerText(decoded(t, w)); !strings.Contains(text, `"code":-32600`) {
				t.Errorf("the upstream asking a 2025-11-25 client got %s, want -32600", text)
			}
			if got := ev.recorded(&ev.refused); !slices.Equal(got, told) {
				t.Errorf("told %q, want %q", got, told)
			}
			inSlot(l)

			l = upstream()
			g, ev = legacyUpGatewayEvents(t, clock, l, withParks(t, clock))
			if text := answerText(served(g, "tid:oid", "tools/call", `"name":"l_x"`, elicits(`{"form":{}}`))); !strings.Contains(text, `"code":-32600`) || strings.Contains(text, "input_required") {
				t.Errorf("a 2026-07-28 client's call ended with %s, want the upstream to get -32600 and the client no input request", text)
			}
			if got := ev.recorded(&ev.refused); !slices.Equal(got, told) {
				t.Errorf("told %q, want %q", got, told)
			}
			inSlot(l)
		})
	}
}

// An upstream's item whose name or URI is given two ways is left out of the list, as a nameless one
// is: the client could read another name than the one byward prefixes and permits. The items beside it stay.
func TestAListedItemWhoseNameIsGivenTwoWaysIsLeftOut(t *testing.T) {
	for _, k := range []*Kind{Tools, Prompts, Resources} {
		value := map[*Kind]string{Tools: `"z"`, Prompts: `"z"`, Resources: `"file:///z"`}[k]
		good := map[*Kind]string{Tools: `"x"`, Prompts: `"x"`, Resources: `"file:///x"`}[k]
		want := map[*Kind]string{Tools: "l_x", Prompts: "l_x", Resources: "l+file:///x"}[k]
		other := map[*Kind]string{Tools: `"other"`, Prompts: `"other"`, Resources: `"file:///other"`}[k]
		for way, members := range twoWays(k.key(), value, other) {
			t.Run(k.Noun+" "+way, func(t *testing.T) {
				l := modern(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					var m struct{ ID json.RawMessage }
					body, _ := io.ReadAll(r.Body)
					_ = json.Unmarshal(body, &m)
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(m.ID)+`,"result":{"resultType":"complete","`+k.field+`":[{`+members+`},{"`+k.key()+`":`+good+`,"Title":1,"title":2,"title":3}]}}`)
				}))
				g, _ := legacyUpGatewayEvents(t, fakeclock.New(time.Now()), l)
				var got []string
				for _, name := range listedRaw(t, k, postMeta(g, caller("tid:oid"), meta, k.list, "")) {
					if strings.HasPrefix(name, "l") {
						got = append(got, name)
					}
				}
				if !slices.Equal(got, []string{want}) {
					t.Errorf("l's items %q, want only %s", got, want)
				}
			})
		}
	}
}
