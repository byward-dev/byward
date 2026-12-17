package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"sync"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/gateway"
	"github.com/byward-dev/byward/internal/permission"
)

// allowedNamesOf is, for each upstream of each gateway resource of cfg and each kind, the names its
// rules allow exactly (permission.Rules.Exact), in cfg's order: what a replica tracks for doctor, and
// what doctor compares the running proxy's answer with (ADR-0036 §24 point 6 as amended 2026-12-17).
// An upstream and kind with none is left out.
func allowedNamesOf(cfg *config.Config) []*allowedNames {
	// The kinds as the rules name them; permit maps them alike (the second copy).
	kinds := []struct {
		k  *gateway.Kind
		pk permission.Kind
	}{{gateway.Tools, permission.Tools}, {gateway.Prompts, permission.Prompts}, {gateway.Resources, permission.Resources}}
	var out []*allowedNames
	for i := range cfg.Resources {
		r := &cfg.Resources[i]
		if !r.IsGateway() || r.Permissions.Empty() {
			continue
		}
		for _, u := range r.Gateway {
			for _, kk := range kinds {
				names := r.Permissions.Exact(u.Name, kk.pk)
				if len(names) == 0 {
					continue
				}
				a := &allowedNames{resource: r.Name, upstream: u.Name, kind: kk.k, held: map[string]bool{}}
				for _, n := range names {
					a.held[n] = false
				}
				out = append(out, a)
			}
		}
	}
	return out
}

// allowedNames are one gateway upstream's exactly allowed names of a kind: whether a list of the kind
// was seen on this replica, and which names one has held.
type allowedNames struct {
	resource, upstream string
	kind               *gateway.Kind
	listed             bool
	held               map[string]bool // by the name as the rules give it
}

// entry is a as the internal listener serves it: each name shown as the log shows it, sorted.
func (a *allowedNames) entry() allowedEntry {
	e := allowedEntry{Resource: a.resource, Upstream: a.upstream, Kind: a.kind.Noun, Listed: a.listed, Allowed: []string{}, Unserved: []string{}}
	for n, held := range a.held {
		shown := shownAllowed(a.kind, n)
		if !slices.Contains(e.Allowed, shown) {
			e.Allowed = append(e.Allowed, shown)
		}
		if !held && !slices.Contains(e.Unserved, shown) {
			e.Unserved = append(e.Unserved, shown)
		}
	}
	slices.Sort(e.Allowed)
	slices.Sort(e.Unserved)
	return e
}

// shownAllowed is an allowed name of kind k as the log shows a name of the kind: a resource's URI as
// a hidden one's (shownURI), anything else cut (shownTool), as #1004's hidden names are.
func shownAllowed(k *gateway.Kind, name string) string {
	if k == gateway.Resources {
		return shownURI(name)
	}
	return shownTool(name)
}

// allowedEntry is one upstream's exactly allowed names of a kind, as GET /doctor/unserved-names
// serves them: whether this replica has seen a list of the kind, every allowed name, and those no
// list has held.
type allowedEntry struct {
	Resource string   `json:"resource"`
	Upstream string   `json:"upstream"`
	Kind     string   `json:"kind"` // "tool", "prompt" or "resource"
	Listed   bool     `json:"listed"`
	Allowed  []string `json:"allowed"`
	Unserved []string `json:"unserved"`
}

// unservedNamesDoc is the internal listener's answer at GET /doctor/unserved-names.
type unservedNamesDoc struct {
	Upstreams []allowedEntry `json:"upstreams"`
}

// unservedNames are the exactly allowed names of this replica's gateway resources, each marked once a
// list has held it (§24 point 6 as amended): doctor reads them from the internal listener, since it
// never lists an upstream itself. It keeps only names the configuration gives, so it is bounded by
// the configuration and serves no name an upstream sent. A nil unservedNames keeps nothing and serves
// none.
type unservedNames struct {
	mu  sync.Mutex
	all []*allowedNames
}

func newUnservedNames(cfg *config.Config) *unservedNames {
	return &unservedNames{all: allowedNamesOf(cfg)}
}

// listed marks the allowed names of k at resource's upstream that names, a list it answered, holds.
func (u *unservedNames) listed(resource string, k *gateway.Kind, upstream string, names []string) {
	if u == nil {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, a := range u.all {
		if a.resource != resource || a.upstream != upstream || a.kind != k {
			continue
		}
		a.listed = true
		for _, n := range names {
			if _, ok := a.held[n]; ok {
				a.held[n] = true
			}
		}
	}
}

func (u *unservedNames) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	doc := unservedNamesDoc{Upstreams: []allowedEntry{}}
	if u != nil {
		u.mu.Lock()
		for _, a := range u.all {
			doc.Upstreams = append(doc.Upstreams, a.entry())
		}
		u.mu.Unlock()
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(doc)
}
