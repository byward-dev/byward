package clientsim

import (
	"encoding/json"
	"testing"
)

// A profile value holding a double quote stays inside its JSON string: the initialize request is
// encoded, not concatenated (CodeQL go/unsafe-quoting).
func TestTheInitializeRequestKeepsEachProfileValueInItsString(t *testing.T) {
	p := Profile{Client: `a"b`, Version: `1"}`, ProtocolVersion: `x","method":"tools/call`}
	var got struct {
		Method string `json:"method"`
		Params struct {
			ProtocolVersion string `json:"protocolVersion"`
			ClientInfo      struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"clientInfo"`
		} `json:"params"`
	}
	if err := json.Unmarshal([]byte(initialize(p)), &got); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if got.Method != "initialize" || got.Params.ProtocolVersion != p.ProtocolVersion || got.Params.ClientInfo.Name != p.Client || got.Params.ClientInfo.Version != p.Version {
		t.Errorf("got %+v; want the method initialize and each value as given", got)
	}
}
