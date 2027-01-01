package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strings"

	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/mcpheader"
	"github.com/byward-dev/byward/internal/mcpmessage"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// conn is the core's side of one upstream: a sub-request through its own handler.
type conn struct {
	u   Upstream
	log *slog.Logger
}

// response is an upstream's JSON-RPC answer to a sub-request: its result or its error.
type response struct {
	Result json.RawMessage
	Error  json.RawMessage
	// status is the HTTP status of a 2026-07-28 upstream's Error, when not 200 (errorStatus).
	status int
	// asked is a legacy upstream's call parked on its elicitation/create, ask (park.go): the call
	// waits for its client's answer, and has neither a result nor an error yet.
	asked *exchange
	ask   []byte
	// failed is why byward answered the request in the upstream's place (an answer.Failed* reason),
	// with an answer or, beside an error, with a status the gateway answers unavailable; empty for the
	// upstream's own answer.
	failed string
	// notRun, beside an error, is that the upstream is known not to have run the request: it was never
	// sent, was refused (answer.MarkNotRun), or went to a session that had ended. False is "may have run".
	notRun bool
}

// withID is r as the answer to the client's request id.
func (r response) withID(id json.RawMessage) []byte {
	if r.Error != nil {
		return answer.Encode(map[string]any{"jsonrpc": "2.0", "id": id, "error": r.Error})
	}
	return answer.Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": r.Result})
}

// subID is the id of every Version sub-request: each is a request of its own, answered on its own
// response. A legacy session numbers its requests instead (legacySession.nextID).
const subID = `1`

var errNoAnswer = errors.New("it gave no answer to the request")

// send sends method with params to the upstream for req's caller, through its handler, and reads
// its answer, at most limit bytes of it. name, for a routed call, is the tool's own name: it is the
// request's Mcp-Name, and the client's Mcp-Param-* headers go with it; a fan-out (name "") sends
// neither (#917 G1). The core sets every MCP header itself, so no header of the client's reaches the
// upstream by this path, its token included (invariant 1). An error is the upstream being
// unavailable: unreachable, answering no JSON-RPC response, over a bound, or refusing Version. A
// JSON-RPC error with the HTTP status MCP gives it is the upstream's answer (errorStatus, #1366).
func (c conn) send(req request, method string, params map[string]json.RawMessage, name string, limit int64) (response, error) {
	if legacy, err := c.u.st.isLegacy(c, req); err != nil {
		return response{notRun: true}, err
	} else if legacy { // a 2025-11-25 upstream, in a session of the caller's own (ADR-0036 §3)
		res, err := c.u.st.send(c, req, method, params, limit)
		if !errors.Is(err, errAnsweredAsVersion) {
			return res, err
		}
		// its own initialize was answered as a 2026-07-28 server answers one: it is sent as Version
		// instead (#1205)
	}
	sub, err := c.request(req, method, params, name)
	if err != nil {
		return response{notRun: true}, err
	}
	ctx, failure := answer.WatchFailure(sub.Context()) // this request's own, never its probe's
	ctx, byward := answer.WatchProxyAnswer(ctx)
	ctx, notRun := answer.WatchNotRun(ctx)
	w, err := c.captured(sub.WithContext(ctx), limit)
	if err != nil {
		return response{failed: failure(), notRun: notRun()}, err
	}
	res, err := readAnswer(w.header.Get("Content-Type"), &w.body, subID, nil)
	code, own := errorCode(res.Error), !byward()
	switch {
	case own && code == mcpmessage.CodeUnsupportedVersion: // with any status: the version byward chose for this request, nothing its client can change
		return response{failed: failure(), notRun: notRun() || listsVersions(res.Error)}, errors.New("it does not speak " + Version)
	case w.status != http.StatusOK && (!own || err != nil || errorStatus(code) != w.status):
		return response{failed: failure(), notRun: notRun()}, fmt.Errorf("it answered HTTP %d", w.status)
	case own && (w.status != http.StatusOK || code == codeMissingCapability || code == mcpmessage.CodeHeaderMismatch): // 200 is all the stdio bridge, or a stream already begun, can send
		res.status = errorStatus(code)
	}
	res.failed = failure()
	return res, err
}

// errorStatus is the HTTP status MCP 2026-07-28 gives a JSON-RPC error of code: with it, the error is
// the upstream's answer. 0 for any other code: passed on with 400, one could make a client take the
// gateway for a 2025-11-25 server (2026-07-28 versioning).
func errorStatus(code int) int {
	switch code {
	case mcpmessage.CodeHeaderMismatch, codeMissingCapability, mcpmessage.CodeInvalidParams:
		return http.StatusBadRequest
	case mcpmessage.CodeMethodNotFound:
		return http.StatusNotFound
	}
	return 0
}

// request is method with params as a Version sub-request for req's caller. name, for a routed call,
// is the tool's own name: it is the request's Mcp-Name, and the client's Mcp-Param-* headers go with
// it; a fan-out (name "") sends neither (#917 G1).
func (c conn) request(req request, method string, params map[string]json.RawMessage, name string) (*http.Request, error) {
	body := answer.Encode(map[string]any{"jsonrpc": "2.0", "id": json.RawMessage(subID), "method": method, "params": params})
	sub, err := http.NewRequestWithContext(subContext(req.r.Context()), http.MethodPost, "", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	u := *req.r.URL // copied, never parsed again: that would cut its query at a "#", which HTTP/2 lets through (#1321)
	sub.URL, sub.Host, sub.RemoteAddr = &u, req.r.Host, req.r.RemoteAddr
	sub.Header.Set("Content-Type", "application/json")
	sub.Header.Set("Accept", "application/json, text/event-stream")
	sub.Header.Set(mcpheader.ProtocolVersion, req.version)
	sub.Header.Set(mcpheader.Method, method)
	if name != "" {
		sub.Header.Set(mcpheader.Name, mcpheader.HeaderValue(name))
		for k, v := range req.r.Header {
			if strings.HasPrefix(k, mcpheader.MCPParamPrefix) {
				sub.Header[k] = v
			}
		}
	}
	return sub, nil
}

// captured runs sub through c's handler and keeps its whole answer, at most limit bytes of it: an
// answer over limit is errOverLimit.
func (c conn) captured(sub *http.Request, limit int64) (*capture, error) {
	w := &capture{header: http.Header{}, limit: limit}
	if err := c.serve(w, sub); err != nil {
		return nil, err
	}
	if w.over {
		return nil, fmt.Errorf("%w: its answer is over %d bytes", errOverLimit, limit)
	}
	return w, nil
}

// asked is captured for a request of the gateway's own, whose answer must be the upstream's: one byward wrote itself
// (answer.WatchProxyAnswer) is errProxyAnswered.
func (c conn) asked(sub *http.Request) (*capture, error) {
	ctx, byward := answer.WatchProxyAnswer(sub.Context())
	w, err := c.captured(sub.WithContext(ctx), maxControlBytes)
	if err == nil && byward() {
		return nil, errProxyAnswered
	}
	return w, err
}

// serve runs c's handler for sub into w. A panic in it is the upstream being unavailable (contain).
func (c conn) serve(w http.ResponseWriter, sub *http.Request) error {
	return contain(sub.Context(), c.log, c.u.Name, func() { c.u.Handler.ServeHTTP(w, sub) })
}

// subContext is the context of a sub-request: the client request's, for its identity, deadline and
// cancellation, without the server's own value, so the relay does not take the capture for the
// server's writer (#917 G1), and with a cut-off record of its own, so sub-requests ending together
// never write the client request's (ADR-0036 §17, P5-3), and without the client request's watch for a
// failure (answer.WatchFailure): one upstream's failure is not the request's, but for the call's own
// send, which watches for itself (send, upstreamState.call; #1261).
func subContext(ctx context.Context) context.Context {
	ctx, _ = answer.WatchFailure(context.WithValue(ctx, http.ServerContextKey, nil))
	return logging.Detached(ctx)
}

// readAnswer reads the JSON-RPC response to id from r: one JSON message, or an event stream
// whose events before it (progress, logs) are passed over. A request from the upstream on the way
// goes to asked, which answers it; with asked nil it is passed over, and the answer never comes.
// Lines are read as they arrive, so asked answers while the upstream waits; r bounds what is read.
func readAnswer(contentType string, r io.Reader, id string, asked func(msg []byte)) (response, error) {
	ct, _, _ := mime.ParseMediaType(contentType)
	if ct != "text/event-stream" {
		body, err := io.ReadAll(r)
		if err != nil {
			return response{}, err
		}
		return parseAnswer(body, id)
	}
	var res response
	found := false
	err := eachEvent(r, func(msg []byte) bool {
		if a, err := parseAnswer(msg, id); err == nil {
			res, found = a, true
			return false
		}
		if e, err := mcpmessage.ParseEnvelope(msg); asked != nil && err == nil && e.Kind() == mcpmessage.KindRequest {
			asked(msg)
		}
		return true
	})
	switch {
	case found:
		return res, nil
	case err == nil:
		return response{}, errNoAnswer
	}
	return response{}, err
}

// eachEvent reads the event stream r, line by line as it arrives, and hands each event's data to
// each, until each returns false or r ends: at its end, with nil; else with r's error.
func eachEvent(r io.Reader, each func(msg []byte) bool) error {
	br := bufio.NewReader(r)
	var data []string
	flush := func() bool {
		defer func() { data = data[:0] }()
		return len(data) == 0 || each([]byte(strings.Join(data, "\n")))
	}
	for {
		line, err := br.ReadString('\n')
		line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
		if line == "" && err == nil {
			if !flush() {
				return nil
			}
		} else if v, ok := strings.CutPrefix(line, "data:"); ok {
			data = append(data, strings.TrimPrefix(v, " "))
		}
		if err != nil {
			if !flush() || errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

// parseAnswer reads one message, the response to id: a result or an error.
func parseAnswer(msg []byte, id string) (response, error) {
	e, err := mcpmessage.ParseEnvelope(msg)
	if err != nil || e.Kind() != mcpmessage.KindResponse || string(e.ID) != id || (e.Result == nil) == (e.Error == nil) {
		return response{}, errNoAnswer
	}
	return response{Result: e.Result, Error: e.Error}, nil
}

// capture is a sub-request's ResponseWriter: its status, headers and body, at most limit bytes. It
// also holds the core's answer to a 2025-11-25 client until legacyAnswer reshapes it, with no limit.
type capture struct {
	header http.Header
	status int
	body   bytes.Buffer
	limit  int64
	over   bool
}

func (w *capture) Header() http.Header { return w.header }

func (w *capture) WriteHeader(status int) {
	if w.status == 0 && status >= 200 { // an informational (1xx) response is not the answer
		w.status = status
	}
}

func (w *capture) Write(b []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	if int64(w.body.Len()+len(b)) > w.limit {
		w.over = true
		return 0, errOverLimit
	}
	return w.body.Write(b)
}

// Flush is a no-op: the answer is read once the handler returns.
func (w *capture) Flush() {}

var errOverLimit = errors.New("gateway: a sub-response is over its bound")
