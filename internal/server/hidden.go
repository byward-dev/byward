package server

import (
	"encoding/json"
	"net/http"
	"sync"
)

// maxHiddenNames bounds the hidden names a replica keeps for doctor, past which it only counts them:
// a bound of its own, since every upstream's list may hold gatewayMaxListItems names and lists
// differ by caller (ADR-0036 §20).
const maxHiddenNames = 1000

// hiddenName is one tool, prompt or resource a gateway resource hid (ADR-0036 §6), its name shown as
// the log shows it (shownTool, shownURI).
type hiddenName struct {
	Kind     string `json:"kind"` // "tool", "prompt" or "resource"
	Resource string `json:"resource"`
	Upstream string `json:"upstream"`
	Name     string `json:"name"`
}

// hiddenNamesDoc is the internal listener's answer at GET /doctor/hidden-names: the names this
// replica hid since it started, and how many more it did not keep.
type hiddenNamesDoc struct {
	Names   []hiddenName `json:"names"`
	Dropped int          `json:"dropped"`
}

// hiddenNames are the names the gateway resources of this replica hid, each name an upstream gave
// once (two may show alike once cut), as the log line
// and the audit record give them (#1004): doctor reads them from the internal listener, since it
// never lists an upstream itself. A nil hiddenNames keeps nothing and serves an empty list.
type hiddenNames struct {
	mu  sync.Mutex
	doc hiddenNamesDoc
}

func (h *hiddenNames) add(n hiddenName) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.doc.Names) < maxHiddenNames {
		h.doc.Names = append(h.doc.Names, n)
	} else {
		h.doc.Dropped++
	}
}

func (h *hiddenNames) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	doc := hiddenNamesDoc{Names: []hiddenName{}}
	if h != nil {
		h.mu.Lock()
		doc.Names, doc.Dropped = append(doc.Names, h.doc.Names...), h.doc.Dropped
		h.mu.Unlock()
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(doc)
}
