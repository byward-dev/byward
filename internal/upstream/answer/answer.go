// Package answer writes a proxy answer: the JSON-RPC response the proxy sends in its own name when
// the upstream's answer cannot or did not come (an upstream refusal, ADR-0025; an upstream timeout,
// ADR-0018 §7). The HTTP relay and the stdio bridge both answer this way, so a client and its model
// see the same message whichever upstream timed out. Encode writes any JSON-RPC message the proxy
// builds itself, such as the gateway's merged list and its routed answers.
package answer

import (
	"context"
	"encoding/json"
	"net/http"
	"sync/atomic"

	"github.com/byward-dev/byward/internal/plainjson"
)

// The message of an upstream that did not answer in time (ADR-0018 §7): a tools/call it may have run
// gets TimeoutRanMessage, any other request TimeoutMessage.
const (
	TimeoutMessage    = "The upstream MCP server did not answer in time; try again later, or ask your operator."
	TimeoutRanMessage = "The upstream MCP server did not answer in time; " + MayHaveRun + ", or ask your operator."
)

// MayHaveRun is what a client is told of a tools/call that its upstream may have run, in place of
// "try again later": a tool may act, so calling it again may act twice (#1373).
const MayHaveRun = "the call may have run: check before calling again"

// JSONRPC answers the request with method and id with msg: a tools/call gets a tool result with
// isError (the spec's tool execution error, which reaches the model in every client); anything else
// a JSON-RPC error -32603 carrying data. A tool result says resultType "complete", which 2026-07-28
// requires of every result (#1359). 2025-11-25 lacks that member but allows any other, so a direct
// resource sends it to every client; a gateway resource removes it for a 2025-11-25 client, as from
// every result.
func JSONRPC(method string, id json.RawMessage, msg string, data any) []byte {
	if method == "tools/call" {
		return Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{
			"resultType": "complete", "content": []map[string]string{{"type": "text", "text": msg}}, "isError": true}})
	}
	return ErrorWithData(id, -32603, msg, data)
}

// Error is a JSON-RPC error response to id with code and msg, and no data: the proxy's answer to a
// message it refuses before any upstream sees it. A nil id answers null, as JSON-RPC 2.0 §5 asks
// when the request's id could not be read.
func Error(id json.RawMessage, code int, msg string) []byte {
	return ErrorWithData(id, code, msg, nil)
}

// ErrorWithData is Error with data in the error object; a nil data is left out.
func ErrorWithData(id json.RawMessage, code int, msg string, data any) []byte {
	if id == nil {
		id = json.RawMessage("null")
	}
	e := map[string]any{"code": code, "message": msg}
	if data != nil {
		e["data"] = data
	}
	return Encode(map[string]any{"jsonrpc": "2.0", "id": id, "error": e})
}

// Encode writes v as one line of JSON. No HTML escaping: the id must come back byte for byte, and
// `<`, `>`, `&` are valid in it; a gateway resource's tool definitions too, as the upstream wrote them.
func Encode(v any) []byte {
	b, err := plainjson.Encode(v)
	if err != nil {
		panic(err) // only maps of strings, numbers, bools and raw JSON already parsed
	}
	return b
}

// Timeout answers the request with method and id whose upstream did not answer in time
// (ADR-0018 §7): the same answer from the HTTP relay and the stdio bridge. Both time a request only
// once it went to the upstream, so a tools/call may have run.
func Timeout(method string, id json.RawMessage) []byte {
	msg := TimeoutMessage
	if method == "tools/call" {
		msg = TimeoutRanMessage
	}
	return JSONRPC(method, id, msg, map[string]bool{"upstreamTimeout": true})
}

// notRunKey marks a request whose sender asked to learn whether its upstream is known not to have run
// it (WatchNotRun).
type notRunKey struct{}

// MarkNotRun records, for a request whose sender asked (WatchNotRun), that its upstream did not run
// it: it was never sent, or the upstream refused it with 401 or 403. Only a path that knows this calls
// it: a request nobody marked may have run.
func MarkNotRun(ctx context.Context) {
	mark(ctx, notRunKey{})
}

// WatchNotRun returns ctx for a request that notRun then reports as known not to have run
// (MarkNotRun).
func WatchNotRun(ctx context.Context) (_ context.Context, notRun func() bool) {
	return watch(ctx, notRunKey{})
}

// watch returns ctx for a request that marked then reports as marked under key (mark).
func watch(ctx context.Context, key any) (_ context.Context, marked func() bool) {
	m := &atomic.Bool{}
	return context.WithValue(ctx, key, m), m.Load
}

// mark marks the request of ctx under key, if its sender watches for it (watch).
func mark(ctx context.Context, key any) {
	if m, ok := ctx.Value(key).(*atomic.Bool); ok {
		m.Store(true)
	}
}

// busyKey marks a request whose sender asked to learn whether byward's own cap refused it (WatchBusy).
type busyKey struct{}

// Busy answers a request byward's own cap refused before any upstream saw it, an HTTP upstream's
// admission (MaxInFlight, MaxStreams) or a stdio process cap: 503 with retryAfter. A sender that
// asked (WatchBusy) learns that this cap refused it, not the upstream: an upstream's own 503 never
// comes through here (#1053).
func Busy(w http.ResponseWriter, r *http.Request, retryAfter string) {
	mark(r.Context(), busyKey{})
	MarkNotRun(r.Context())
	w.Header().Set("Retry-After", retryAfter)
	http.Error(w, "upstream busy", http.StatusServiceUnavailable)
}

// WatchBusy returns ctx for a request whose refusal by byward's own cap busy then reports (Busy).
func WatchBusy(ctx context.Context) (_ context.Context, busy func() bool) {
	return watch(ctx, busyKey{})
}

// Unwatched returns ctx for a request of byward's own that a watched request sends on its way
// (WatchBusy), such as the DELETE that ends a session whose initialize failed: its refusal is not
// the watched request's.
func Unwatched(ctx context.Context) context.Context { return context.WithValue(ctx, busyKey{}, nil) }

// Pong answers the ping with id: 2025-11-25 has its receiver "respond promptly with an empty response".
func Pong(id json.RawMessage) []byte {
	return Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{}})
}

// ListenComplete is the completion result of the 2026-07-28 subscriptions/listen with id, which ends
// the subscription: it is named by the listen request's own id (2026-07-28 subscriptions).
func ListenComplete(id json.RawMessage) []byte {
	return Encode(map[string]any{"jsonrpc": "2.0", "id": id,
		"result": map[string]any{"resultType": "complete", "_meta": map[string]any{"io.modelcontextprotocol/subscriptionId": id}}})
}

// proxyAnswerKey marks a request whose sender asked to learn whether byward answered it itself
// rather than its upstream (WatchProxyAnswer).
type proxyAnswerKey struct{}

// MarkProxyAnswer records, for a request whose sender asked (WatchProxyAnswer), that byward answers
// it itself, not its upstream: a refusal decided before relaying (relay.Answer), an upstream refusal
// (401, 403) the relay rewrites or relays as 200 (ADR-0025), a timeout, or a request its stdio
// process exited on. Such an answer says nothing of the upstream's era, nor that it refused an
// initialize (#1205). The stdio bridge's 400 for a process its own probe found to be 2025-11-25 is
// not marked: it tells the era.
//
// reason is why the request failed (a Failed* reason), for the sender that asked for it
// (WatchFailure), since the answer's status may be 200; empty for one that is no failure.
func MarkProxyAnswer(ctx context.Context, reason string) {
	mark(ctx, proxyAnswerKey{})
	if failed, ok := ctx.Value(failureKey{}).(*atomic.Value); ok && reason != "" {
		failed.Store(reason)
	}
}

// Why byward answered a request in its upstream's place: a closed set, for the audit's reason (#1261).
const (
	FailedRefused         = "upstream_refused"         // the upstream answered it 401 or 403
	FailedTimeout         = "upstream_timeout"         // the upstream did not answer it in time
	FailedExited          = "upstream_exited"          // its stdio process exited while it waited for the answer; not one that exits on initialize before it writes anything, or before it answers the era probe: both get 502
	FailedDownstreamToken = "downstream_token_refused" // no downstream token could be had for it, so it was not relayed
)

// failureKey marks a request whose sender asked to learn why byward answered it in its upstream's
// place (WatchFailure).
type failureKey struct{}

// WatchFailure returns ctx for a request whose failure failure then reports (MarkProxyAnswer): a
// Failed* reason, or empty for a request that did not fail so.
func WatchFailure(ctx context.Context) (_ context.Context, failure func() string) {
	failed := &atomic.Value{}
	return context.WithValue(ctx, failureKey{}, failed), func() string {
		reason, _ := failed.Load().(string)
		return reason
	}
}

// WatchProxyAnswer returns ctx for a request whose answer by byward itself proxyAnswer then reports
// (MarkProxyAnswer).
func WatchProxyAnswer(ctx context.Context) (_ context.Context, proxyAnswer func() bool) {
	return watch(ctx, proxyAnswerKey{})
}
