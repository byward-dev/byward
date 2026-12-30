package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/testutil/logsink"
	"github.com/byward-dev/byward/internal/testutil/rawanswer"
)

// upstreamText is one place where an HTTP upstream's own text could reach byward's log (#1304): log is
// what the whole program logs of an upstream that says v there, up to and including the line that
// tells of it, whose error or reason is line, a %d in it the JSON-RPC error's code.
type upstreamText struct {
	name string
	log  func(v string) string
	line string
}

// upstreamTexts are those places. Each runs one proxy, started at its first use and stopped with the
// test. The last takes the process's standard logger, as the proxy started last does, so it stays last.
func upstreamTexts(t *testing.T) []upstreamText {
	listen, trailer, idle := &talkingUpstream{}, &talkingUpstream{}, &talkingUpstream{}
	listen.answer = func(w http.ResponseWriter, method, v string, code int64) {
		answer := map[string]any{"jsonrpc": "2.0", "id": 1}
		if method == "server/discover" {
			answer["result"] = map[string]any{"resultType": "complete", "supportedVersions": []string{"2026-07-28"}, "capabilities": map[string]any{}}
		} else {
			answer["error"] = map[string]any{"code": code, "message": v, "data": map[string]any{"x-api-key": v}}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(answer)
	}
	const head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
	trailer.answer = func(w http.ResponseWriter, _, v string, _ int64) {
		rawanswer.Handler(head+"Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\nX-Api-Key: "+v+"\x01\r\n\r\n")(w, nil) // the control character is what Go refuses, as in rawanswer.RefusedTrailer
	}
	idle.answer = func(w http.ResponseWriter, _, v string, _ int64) {
		rawanswer.Handler(head+"Content-Length: 2\r\n\r\n{}"+v)(w, nil)
	}
	return []upstreamText{
		{"a gateway upstream's error to a listen", listen.logs(t, true, "subscriptions/listen", "a gateway upstream's listen ended"), "it answered the listen with a JSON-RPC error %d"},
		{"an upstream's malformed trailer line", trailer.logs(t, false, "tools/list", "upstream error"), "a malformed header or trailer line"},
		{"what an upstream sends on an idle connection", idle.logs(t, false, "tools/list", "Go's standard library logged a warning"), "Unsolicited response received on idle HTTP channel starting with … (not shown: it quotes what was received)"},
	}
}

// talkingUpstream answers each request with answer, told its method, the text it is to say now, and a
// JSON-RPC error code no earlier text had.
type talkingUpstream struct {
	answer func(w http.ResponseWriter, method, v string, code int64)
	say    atomic.Pointer[string]
	code   atomic.Int64
}

// logs is upstreamText's log for u, behind a gateway resource or alone: it makes u say v, sends a
// client's request for method, and waits for a line with message msg, holding the code if the line has one.
func (u *talkingUpstream) logs(t *testing.T, gateway bool, method, msg string) func(v string) string {
	const public = "http://127.0.0.1:1"
	var logs *logsink.Watch
	var addr string
	start := func() {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			u.answer(w, r.Header.Get("Mcp-Method"), *u.say.Load(), u.code.Load())
		}))
		t.Cleanup(srv.Close)
		env := []string{"BYWARD_INSECURE_NO_AUTH=true", "BYWARD_LISTEN=127.0.0.1:0", "BYWARD_INTERNAL_LISTEN="}
		if gateway {
			file, _ := json.Marshal(map[string]any{"resources": []any{map[string]any{"name": "g", "path": "/mcp", "scope": "tools", // strings always marshal
				"upstreams": []any{map[string]any{"name": "a", "upstream-url": srv.URL + "/mcp"}}}}})
			env = append(env, "BYWARD_PUBLIC_URL="+public, "BYWARD_RESOURCES_FILE="+writeFile(t, filepath.Join(t.TempDir(), "resources.json"), string(file), 0o600))
		} else {
			env = append(env, "BYWARD_PUBLIC_URL="+public+"/mcp", "BYWARD_UPSTREAM_URL="+srv.URL+"/mcp")
		}
		ctx, stop := context.WithCancel(context.Background())
		listening, done := make(chan struct{}), make(chan struct{})
		logs = logsink.NewWatch(func(p []byte) bool { return strings.Contains(string(p), `"msg":"listening"`) }, func() { close(listening) })
		go func() { defer close(done); run(ctx, nil, env, io.Discard, logs) }()
		t.Cleanup(func() { stop(); <-done })
		select {
		case <-listening:
		case <-done:
			t.Fatalf("the proxy did not start: %s", logs.String())
		}
		for _, r := range logsink.Records[struct{ Msg, Listen string }](t, logs.String()) {
			if r.Msg == "listening" {
				addr = r.Listen
			}
		}
	}
	return func(v string) string {
		t.Helper()
		u.say.Store(&v)
		code := fmt.Sprint(u.code.Add(-1))
		if logs == nil {
			start()
		}
		before := len(logs.String())
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		body := `{"jsonrpc":"2.0","id":7,"method":"` + method + `","params":{"notifications":{"toolsListChanged":true},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"c","version":"1"}}}}`
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+addr+"/mcp", strings.NewReader(body))
		req.Host = strings.TrimPrefix(public, "http://")
		req.Header = http.Header{"Content-Type": {"application/json"}, "Accept": {"application/json, text/event-stream"}, "Mcp-Protocol-Version": {"2026-07-28"}, "Mcp-Method": {method}}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { // and wait for the request's end, or the next listen joins this one and waits out its backoff
			_ = res.Body.Close()
			for ctx.Err() == nil && !strings.Contains(logs.String()[before:], `"msg":"request"`) {
				time.Sleep(time.Millisecond)
			}
		}()
		for ctx.Err() == nil {
			got := logs.String()[before:]
			for line := range strings.Lines(got) {
				if strings.Contains(line, `"msg":"`+msg+`"`) && (!gateway || strings.Contains(line, code)) {
					return got
				}
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatalf("status %d, and no line %q: %s", res.StatusCode, msg, logs.String()[before:])
		return ""
	}
}

// An HTTP upstream gets the operator's credential, and can send it back. Whatever it says to a refused
// listen, in a trailer line Go refuses, or on an idle connection, the whole program logs what
// happened and none of the upstream's text (invariant 2, #1304). The value has no shape the redaction knows.
func TestAnUpstreamsTextNeverReachesTheLog(t *testing.T) {
	const credential = "canary-op-key-7f3a91c2"
	for _, s := range upstreamTexts(t) {
		t.Run(s.name, func(t *testing.T) {
			got := s.log(credential)
			want := s.line
			if strings.Contains(want, "%d") {
				want = fmt.Sprintf(want, -1)
			}
			found := false
			for _, r := range logsink.Records[struct{ Error, Reason string }](t, got) {
				found = found || r.Error == want || r.Reason == want
			}
			if !found || strings.Contains(got, credential) {
				t.Errorf("log %s; want a line saying %q, without the upstream's %q", got, want, credential)
			}
		})
	}
}
