package gateway

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/upstream/answer"
)

// answering is an upstream with one item of each kind, which answers method with status and body, and
// everything else as fakeUpstream does. byward marks that answer as the proxy's own.
func answering(method string, status int, body string, byward bool) http.Handler {
	up := &fakeUpstream{name: "a", tools: []string{"x"}, prompts: []string{"x"}, uris: []string{"file:///x"}}
	return bywardAnswers(up, func(w http.ResponseWriter, r *http.Request, sent []byte) bool {
		if !strings.Contains(string(sent), `"`+method+`"`) {
			return false
		}
		if byward {
			answer.MarkProxyAnswer(r.Context(), answer.FailedRefused)
		}
		writeJSON(w, status, []byte(body))
		return true
	})
}

const upstreamError = `{"jsonrpc":"2.0","id":1,"error":{"code":%d,"message":"no","data":{"k":"v"}}}`

// refusedVersion is a 2026-07-28 server's refusal of the version a request names.
const refusedVersion = `{"jsonrpc":"2.0","id":1,"error":{"code":-32022,"message":"no","data":{"supported":["2025-11-25"],"requested":"2026-07-28"}}}`

// calls is a call of each kind's one item at answering, as parkKinds (park_test.go) is at its upstream.
var calls = []struct {
	k      *Kind
	params string
}{{Tools, `"name":"a_x"`}, {Prompts, `"name":"a_x"`}, {Resources, `"uri":"a+file:///x"`}}

// #1366: MCP 2026-07-28 gives some JSON-RPC errors an HTTP status: 400 for -32020, -32021 and -32602,
// 404 for -32601. Such an answer is the upstream's own, so a 2026-07-28 client gets it whole, with that
// status, and nothing calls the upstream unavailable. -32020 and -32021 get their 400 even when they came
// with 200, as from a stdio upstream; any other error sent with 200 keeps it.
func TestAnUpstreamsErrorWithItsHTTPStatusReachesTheClient(t *testing.T) {
	for _, c := range calls {
		for _, e := range []struct{ sent, code, want int }{{400, -32020, 400}, {400, -32021, 400}, {200, -32021, 400}, {200, -32020, 400}, {400, -32602, 400}, {404, -32601, 404}, {200, -32602, 200}, {200, -32601, 200}, {200, -32603, 200}} {
			t.Run(fmt.Sprintf("%s %d %d", c.k.Noun, e.sent, e.code), func(t *testing.T) {
				g, ev := newGateway(t, time.Now)
				setUpstreams(g, Upstream{Name: "a", Handler: answering(c.k.call, e.sent, fmt.Sprintf(upstreamError, e.code), false)})
				status, out := post(g, c.k.call, c.params, time.Time{})
				if got, _ := out["error"].(map[string]any); status != e.want || got["code"] != float64(e.code) || got["message"] != "no" || !equalJSON(got["data"], map[string]any{"k": "v"}) {
					t.Errorf("%d %v, want %d and the upstream's own error", status, out, e.want)
				}
				if failed := ev.recorded(&ev.failed); len(failed) != 0 {
					t.Errorf("Failed was told %q, want nothing: the upstream answered", failed)
				}
			})
		}
	}
}

// #1366: an answer byward made of an upstream's refusal, such as a 403 relayed with its JSON-RPC body
// and 200, is not the upstream's own: it keeps its status and its reason, whatever its code.
func TestAnErrorBywardAnswersWithKeepsItsStatus(t *testing.T) {
	for _, code := range []int{-32020, -32021, -32022} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			g, ev := newGateway(t, time.Now)
			setUpstreams(g, Upstream{Name: "a", Handler: answering("tools/call", http.StatusOK, fmt.Sprintf(upstreamError, code), true)})
			status, out := post(g, "tools/call", `"name":"a_x"`, time.Time{})
			if got, _ := out["error"].(map[string]any); status != http.StatusOK || got["code"] != float64(code) {
				t.Errorf("%d %v, want 200 and the error %d", status, out, code)
			}
			if failed := ev.recorded(&ev.failed); !slices.Equal(failed, []string{"tool " + answer.FailedRefused}) {
				t.Errorf("Failed was told %q, want %s once", failed, answer.FailedRefused)
			}
			lg, _ := legacyGateway(t, legacyRing(t), time.Now)
			setUpstreams(lg, Upstream{Name: "a", Handler: answering("tools/call", http.StatusOK, fmt.Sprintf(upstreamError, code), true)})
			w := legacyPost(lg, "tid:oid", initialized(t, lg, "tid:oid"), `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"a_x"}}`)
			if got, _ := decoded(t, w)["error"].(map[string]any); w.Code != http.StatusOK || got["code"] != float64(code) {
				t.Errorf("a 2025-11-25 client got %d %s, want 200 and the error %d", w.Code, w.Body, code)
			}
		})
	}
}

// #1366: any other HTTP error stays an outage: one whose body is no JSON-RPC error for byward's
// request, one with a status MCP does not give that error, one byward wrote in the upstream's place,
// and -32022 with any status, which is about the version byward chose for its own request, not one the client can change.
func TestAnyOtherHTTPErrorIsTheUpstreamBeingUnavailable(t *testing.T) {
	invalid := fmt.Sprintf(upstreamError, -32602)
	for _, c := range []struct {
		name   string
		status int
		body   string
		byward bool
		reason string
		notRun bool // its client is told to try again: the upstream is known not to have run the call (#1373)
	}{
		{"no JSON", 400, "secret upstream text", false, FailedUnavailable, false},
		{"a JSON object that is no JSON-RPC answer", 400, `{"error":"bad"}`, false, FailedUnavailable, false},
		{"an error without the request's id", 400, strings.Replace(invalid, `"id":1`, `"id":null`, 1), false, FailedUnavailable, false},
		{"a result", 400, `{"jsonrpc":"2.0","id":1,"result":{}}`, false, FailedUnavailable, false},
		{"a code MCP gives no status", 400, fmt.Sprintf(upstreamError, -32000), false, FailedUnavailable, false},
		{"-32601 with 400", 400, fmt.Sprintf(upstreamError, -32601), false, FailedUnavailable, false},
		{"a null error", 400, `{"jsonrpc":"2.0","id":1,"error":null}`, false, FailedUnavailable, false},
		{"an error that is no object", 400, `{"jsonrpc":"2.0","id":1,"error":"no"}`, false, FailedUnavailable, false},
		{"an error without a code", 400, `{"jsonrpc":"2.0","id":1,"error":{"message":"no"}}`, false, FailedUnavailable, false},
		{"unsupported version with 200", 200, refusedVersion, false, FailedUnavailable, true},
		{"unsupported version with 500", 500, refusedVersion, false, FailedUnavailable, true},
		{"-32022 naming no version", 400, fmt.Sprintf(upstreamError, -32022), false, FailedUnavailable, false},
		{"-32022 naming no version, with 200", 200, fmt.Sprintf(upstreamError, -32022), false, FailedUnavailable, false},
		{"-32022 with an empty list of versions", 400, strings.Replace(refusedVersion, `"2025-11-25"`, "", 1), false, FailedUnavailable, false},
		{"another code with 404", 404, invalid, false, FailedUnavailable, false},
		{"401", 401, invalid, false, FailedUnavailable, false},
		{"500", 500, invalid, false, FailedUnavailable, false},
		{"unsupported version", 400, refusedVersion, false, FailedUnavailable, true},
		{"over the byte bound", 400, strings.Replace(invalid, `"no"`, `"`+strings.Repeat("x", 1<<20)+`"`, 1), false, FailedUnavailable, false},
		{"byward's own", 400, invalid, true, answer.FailedRefused, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			g, ev := newGateway(t, time.Now)
			setUpstreams(g, Upstream{Name: "a", Handler: answering("tools/call", c.status, c.body, c.byward)})
			status, out := post(g, "tools/call", `"name":"a_x"`, time.Time{})
			want := "The upstream a is temporarily unavailable; " + toldRan(Tools)
			if c.notRun {
				want = "The upstream a is temporarily unavailable; try again later."
			}
			if status != http.StatusOK || !strings.Contains(fmt.Sprint(out["result"]), want) {
				t.Errorf("%d %v, want 200 and %q", status, out, want)
			}
			if failed := ev.recorded(&ev.failed); !slices.Equal(failed, []string{"tool " + c.reason}) {
				t.Errorf("Failed was told %q, want %s once", failed, c.reason)
			}
		})
	}
}

// #1366: a list is read by the same rule: 404 with -32601, which MCP 2026-07-28 requires of a server
// without that kind, is an empty list, whole and not retried, as with 200; and 400 with an error is
// the upstream's error, not an outage.
func TestAListsErrorWithItsHTTPStatusIsTheUpstreamsAnswer(t *testing.T) {
	for _, c := range calls {
		for _, e := range []struct {
			status, code int
			omitted      []string
		}{{200, -32601, nil}, {404, -32601, nil}, {400, -32602, []string{"a: " + OmittedError}}, {400, -32022, []string{"a: " + OmittedUnavailable}}, {200, -32022, []string{"a: " + OmittedUnavailable}}, {400, -32000, []string{"a: " + OmittedUnavailable}}} {
			t.Run(fmt.Sprintf("%s %d %d", c.k.Noun, e.status, e.code), func(t *testing.T) {
				g, ev := newGateway(t, time.Now)
				setUpstreams(g, Upstream{Name: "a", Handler: answering(c.k.list, e.status, fmt.Sprintf(upstreamError, e.code), false)})
				status, out := post(g, c.k.list, "", time.Now().Add(time.Hour)) // ttlMs is capped at the token's life
				res, _ := out["result"].(map[string]any)
				retried := pendingRetries(g) != 0
				if left := e.omitted != nil; retried != left || (res["ttlMs"] == float64(0)) != left {
					t.Errorf("retried %v, ttlMs %v; want a retry and a partial list only when a is left out", retried, res["ttlMs"])
				}
				if omitted := ev.recorded(&ev.omitted); status != http.StatusOK || len(listed(t, c.k, out)) != 0 || !slices.Equal(omitted, e.omitted) {
					t.Errorf("%d %v, omitted %q; want an empty list, omitted %q", status, out, omitted, e.omitted)
				}
			})
		}
	}
}

// #1366: a 2025-11-25 client gets HTTP 200 with every such error, since 404 would end its session. An
// error it can do nothing about says so in words, as a tool result, which reaches the model, or an
// error for a prompt or resource: -32021, input it cannot give, and a tool's -32020, headers the
// gateway takes from a 2026-07-28 client only. That result has no resultType, which is 2026-07-28's (#1359).
func TestALegacyClientIsToldWhatAnUpstreamsErrorMeans(t *testing.T) {
	const headers = "The tool needs request headers this client cannot send through the gateway"
	for _, c := range []struct {
		k            *Kind
		params       string
		status, code int
		told         string // "" for the upstream's own error
	}{
		{Tools, `"name":"a_x"`, 400, -32021, "The tool asked for input this client cannot give through the gateway"},
		{Tools, `"name":"a_x"`, 200, -32021, "The tool asked for input this client cannot give through the gateway"},
		{Prompts, `"name":"a_x"`, 400, -32021, "The prompt asked for input this client cannot give through the gateway"},
		{Resources, `"uri":"a+file:///x"`, 400, -32021, "The resource asked for input this client cannot give through the gateway"},
		{Tools, `"name":"a_x"`, 400, -32020, headers},
		{Tools, `"name":"a_x"`, 200, -32020, headers},
		{Prompts, `"name":"a_x"`, 400, -32020, ""},
		{Resources, `"uri":"a+file:///x"`, 400, -32020, ""},
		{Tools, `"name":"a_x"`, 400, -32602, ""},
		{Tools, `"name":"a_x"`, 404, -32601, ""},
	} {
		t.Run(fmt.Sprintf("%s %d %d", c.k.Noun, c.status, c.code), func(t *testing.T) {
			g, _ := legacyGateway(t, legacyRing(t), time.Now)
			setUpstreams(g, Upstream{Name: "a", Handler: answering(c.k.call, c.status, fmt.Sprintf(upstreamError, c.code), false)})
			sid := initialized(t, g, "tid:oid")
			w := legacyPost(g, "tid:oid", sid, `{"jsonrpc":"2.0","id":4,"method":"`+c.k.call+`","params":{`+c.params+`}}`)
			out := decoded(t, w)
			if w.Code != http.StatusOK || out["id"] != float64(4) {
				t.Errorf("%d %v, want 200 for request 4", w.Code, out)
			}
			res, _ := out["result"].(map[string]any)
			e, _ := out["error"].(map[string]any)
			switch {
			case c.told == "":
				if e["code"] != float64(c.code) || e["message"] != "no" {
					t.Errorf("answer %v, want the upstream's error %d", out, c.code)
				}
			case c.k == Tools:
				if e != nil || res["isError"] != true || res["resultType"] != nil || !strings.Contains(fmt.Sprint(res["content"]), c.told) {
					t.Errorf("answer %v, want a tool result with isError, no resultType, saying %q", out, c.told)
				}
			default:
				if msg, _ := e["message"].(string); e["code"] != float64(-32603) || !strings.Contains(msg, c.told) {
					t.Errorf("answer %v, want -32603 saying %q", out, c.told)
				}
			}
		})
	}
}
