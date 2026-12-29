//go:build linux || darwin

package server

import (
	"net/url"
	"strings"
	"syscall"
	"testing"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/testutil/logsink"
)

// While a gateway call waits for its user, byward answers its stdio upstream's ping (#1272): the
// gateway reads no stream of that call meanwhile, so an upstream that sends keep-alives had no answer
// and exited, and the user's answer came too late.
func TestAStdioUpstreamsPingIsAnsweredWhileAGatewayCallWaitsForItsUser(t *testing.T) {
	e := severalServerWith(t, severalOptions{stdio: true, gateway: true})
	access, _ := e.tokenFor(gatewayResource)
	readAnswer(t, e.modern(access, "tools/list", ""))
	state := parkedState(t, answerMap(t, e.modern(access, "tools/call", "b_elicit", declaresElicitation)))

	pid := 0 // of the call's process, the last one of b's started
	for _, rec := range logsink.Records[struct {
		Msg, Upstream string
		Process       int
	}](t, e.logs.String()) {
		if rec.Msg == "upstream process started" && rec.Upstream == "b" {
			pid = rec.Process
		}
	}
	if pid <= 0 {
		t.Fatal("no process of upstream b was logged")
	}
	if err := syscall.Kill(pid, syscall.SIGUSR2); err != nil { // fakestdio pings its client
		t.Fatal(err)
	}
	eventually(t, "the ping's answer", func() bool {
		return strings.Contains(e.logs.String(), `ping answered: {\"id\":\"keepalive\",\"jsonrpc\":\"2.0\",\"result\":{}}`)
	})
	out := answerMap(t, e.modern(access, "tools/call", "b_elicit", declaresElicitation, func(params map[string]any) {
		params["requestState"] = state
		params["inputResponses"] = map[string]any{"elicitation": map[string]any{"action": "decline"}}
	}))
	if res, _ := out["result"].(map[string]any); res["action"] != "decline" { // fakestdio's elicit answers with the client's answer
		t.Errorf("the call, answered, got %v, want the user's answer as the result", out)
	}
}

// Only a gateway resource's upstream has its pings answered by the bridge: in direct mode they are the
// client's to answer.
func TestOnlyAGatewaysStdioBridgeAnswersPings(t *testing.T) {
	cfg := &config.Config{PublicURL: &url.URL{Scheme: "https", Host: "mcp.example.com"}}
	for name, want := range map[string]bool{"": false, "b": true} {
		if got := stdioBridgeConfig(cfg, &config.Upstream{Name: name}, nil, nil).AnswerPings; got != want {
			t.Errorf("upstream %q: AnswerPings = %v, want %v", name, got, want)
		}
	}
}
