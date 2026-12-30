package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	stdlog "log"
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
// what the whole program logs of an upstream that says v there, until the request's own line, and
// line is the error or reason that tells of it.
type upstreamText struct {
	name string
	log  func(t *testing.T, v string) string
	line string
}

// upstreamTexts are those places. Each runs one proxy, started at its first use and stopped with the
// test. The last takes the process's standard logger, as the proxy started last does, so it stays last.
func upstreamTexts(t *testing.T) []upstreamText {
	listen, trailer, first, idle := &talkingUpstream{}, &talkingUpstream{}, &talkingUpstream{}, &talkingUpstream{}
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
	first.answer = func(w http.ResponseWriter, _, v string, _ int64) { rawanswer.Handler(v+"\r\n\r\n")(w, nil) }
	idle.answer = func(w http.ResponseWriter, _, v string, _ int64) {
		rawanswer.Handler(head+"Content-Length: 2\r\n\r\n{}"+v)(w, nil)
	}
	return []upstreamText{
		{"a gateway upstream's error to a listen", listen.logs(t, true, "subscriptions/listen", "a gateway upstream's listen ended"), "it answered the listen with a JSON-RPC error -1"},
		{"an upstream's malformed trailer line", trailer.logs(t, false, "tools/list", "upstream error"), "a malformed header or trailer line"},
		{"an upstream's answer that is no HTTP", first.logs(t, false, "tools/list", "upstream error"), "net/http: HTTP/1.x transport connection broken: malformed HTTP response … (not shown: it quotes what was received)"},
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

// logs is upstreamText's log for u, behind a resource in gateway mode or in direct mode: it makes u say v, sends a
// client's request for method, and waits for a line with message msg, for a gateway's with that code, and then
// for the request's own. The proxy runs until owner ends.
func (u *talkingUpstream) logs(owner *testing.T, gateway bool, method, msg string) func(t *testing.T, v string) string {
	const public = "http://127.0.0.1:1"
	var logs *logsink.Watch
	var addr string
	start := func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			u.answer(w, r.Header.Get("Mcp-Method"), *u.say.Load(), u.code.Load())
		}))
		owner.Cleanup(srv.Close)
		env := []string{"BYWARD_INSECURE_NO_AUTH=true", "BYWARD_LISTEN=127.0.0.1:0", "BYWARD_INTERNAL_LISTEN="}
		if gateway {
			file, _ := json.Marshal(map[string]any{"resources": []any{map[string]any{"name": "g", "path": "/mcp", "scope": "tools", // strings always marshal
				"upstreams": []any{map[string]any{"name": "a", "upstream-url": srv.URL + "/mcp"}}}}})
			env = append(env, "BYWARD_PUBLIC_URL="+public, "BYWARD_RESOURCES_FILE="+writeFile(t, filepath.Join(owner.TempDir(), "resources.json"), string(file), 0o600))
		} else {
			env = append(env, "BYWARD_PUBLIC_URL="+public+"/mcp", "BYWARD_UPSTREAM_URL="+srv.URL+"/mcp")
		}
		ctx, stop := context.WithCancel(context.Background())
		done := make(chan struct{})
		var listening func(*testing.T) string
		logs, listening = listenWatch()
		go func() { defer close(done); run(ctx, nil, env, io.Discard, logs) }()
		owner.Cleanup(func() {
			http.DefaultClient.CloseIdleConnections() // the client may hold one it never used, and Shutdown waits 5 s for a request on it
			stop()
			<-done
		})
		addr = listening(t)
	}
	return func(t *testing.T, v string) string {
		t.Helper()
		u.say.Store(&v)
		code := fmt.Sprint(u.code.Add(-1))
		if logs == nil {
			start(t)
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
		wait := func(what string, there func(line string) bool) {
			for ctx.Err() == nil {
				for line := range strings.Lines(logs.String()[before:]) {
					if there(line) {
						return
					}
				}
				time.Sleep(time.Millisecond)
			}
			t.Errorf("status %d, and no line %s: %s", res.StatusCode, what, logs.String()[before:])
		}
		wait(msg, func(line string) bool {
			return strings.Contains(line, `"msg":"`+msg+`"`) && (!gateway || strings.Contains(line, " error "+code+`"`))
		})
		_ = res.Body.Close() // a listen's request ends here; the next one would join it before that, and wait out its backoff
		wait("request", func(line string) bool { return strings.Contains(line, `"msg":"request"`) })
		return logs.String()[before:]
	}
}

// An HTTP upstream gets the operator's credential, and can send it back. Whatever it says to a refused
// listen, in a trailer line Go refuses, in place of an HTTP answer, or on an idle connection, the whole program logs what
// happened and none of the upstream's text (invariant 2, #1304). The value has no shape the redaction knows.
func TestAnHTTPUpstreamsTextNeverReachesTheLog(t *testing.T) {
	const credential = "canary-op-key-7f3a91c2"
	for _, s := range upstreamTexts(t) {
		t.Run(s.name, func(t *testing.T) {
			got := s.log(t, credential)
			found := false
			for _, r := range logsink.Records[struct{ Error, Reason string }](t, got) {
				found = found || r.Error == s.line || r.Reason == s.line
			}
			if !found || strings.Contains(got, credential) {
				t.Errorf("log %s; want a line saying %q, without the upstream's %q", got, s.line, credential)
			}
		})
	}
}

// A command, such as doctor, runs before the proxy's log exists: what Go's packages log then is on stderr
// without what it quotes too (#1304).
func TestWhatGoLogsDuringACommandIsShownWithoutWhatItQuotes(t *testing.T) {
	commands["talk"] = command{run: func(context.Context, []string, []string, io.Writer, io.Writer) int {
		stdlog.Printf("starting with %q", "canary-op-key")
		return exitOK
	}}
	defer delete(commands, "talk")
	var stderr strings.Builder
	code := run(t.Context(), []string{"talk"}, nil, io.Discard, &stderr)
	if want := `level=WARN msg="Go's standard library logged a warning" reason="starting with … (not shown: it quotes what was received)"` + "\n"; code != exitOK || !strings.HasSuffix(stderr.String(), want) || strings.Contains(stderr.String(), "canary") {
		t.Fatalf("exit %d, stderr %q; want one line ending %q", code, stderr.String(), want)
	}
}
