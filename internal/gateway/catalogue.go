package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"sync"
	"time"

	"github.com/byward-dev/byward/internal/upstream/answer"
)

// entry is one tool of the caller's visible catalogue (§20).
type entry struct {
	name     string          // prefixed, as the client sees it
	upstream string          // its upstream's name
	original string          // the upstream's own name
	def      json.RawMessage // the definition under the prefixed name
	live     bool            // its upstream answered the list it came from
}

// catalogue is what one caller may see (§20). Hiding happens only where it is built; lists and
// calls only read it.
type catalogue struct {
	listed  []*entry          // of the upstreams that answered, in the upstreams' order
	byName  map[string]*entry // listed, and a left-out upstream's last good list, for calls (§5 as amended)
	partial bool              // an upstream was left out
}

// lookup finds name by exact lookup, never by splitting it (§6).
func (c *catalogue) lookup(name string) (*entry, bool) {
	e, ok := c.byName[name]
	return e, ok
}

// toolName is the spec's tool name: 1 to 128 of [A-Za-z0-9_.-] (§6).
var toolName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

// catalogue builds req's caller's visible catalogue: each upstream's list, fetched anew when fresh
// is set or the cached one is old, merged under prefixed names. An upstream that cannot list is left
// out, and its last good list still resolves calls.
func (g *Gateway) catalogue(req request, fresh bool) *catalogue {
	lists := make([]*upstreamList, len(g.c.Upstreams))
	fetched := false
	var wg sync.WaitGroup
	for i, u := range g.c.Upstreams {
		key := listKey{caller: req.caller, upstream: u.Name}
		cached := g.lists.get(key)
		// A failed list is cached too, with its last good tools: else every call, to any upstream,
		// would wait for a down one's list again (§5: one dead server breaks no one else's).
		if !fresh && cached != nil && g.c.Now().Sub(cached.at) < g.c.CacheFor {
			lists[i] = cached
			continue
		}
		fetched = true
		wg.Go(func() {
			tools, err := g.listTools(req, u)
			l := &upstreamList{at: g.c.Now(), tools: tools, ok: err == nil}
			if err != nil {
				if cached != nil {
					l.tools = cached.tools // the last good list, for calls only
				}
				reason := OmittedUnavailable
				if le, ok := errors.AsType[*listError](err); ok {
					reason = le.reason
				}
				g.c.Log.WarnContext(req.r.Context(), "an upstream is left out of a tools list", "upstream", u.Name, "reason", reason, "error", err.Error())
				if g.c.Omitted != nil {
					g.c.Omitted(req.r, u.Name, reason)
				}
			}
			if err == nil || req.r.Context().Err() == nil { // a list its client gave up on says nothing of the upstream
				g.lists.put(key, l)
			}
			lists[i] = l
		})
	}
	wg.Wait()
	if fetched && g.c.FannedOut != nil {
		g.c.FannedOut(req.r)
	}
	cat := &catalogue{byName: map[string]*entry{}}
	for i, l := range lists {
		up := g.c.Upstreams[i].Name
		cat.partial = cat.partial || !l.ok
		for _, t := range l.tools {
			prefixed := up + "_" + t.name
			if !toolName.MatchString(prefixed) {
				if g.c.Hidden != nil && g.hidden.first(up+"\x00"+t.name) {
					g.c.Hidden(up, t.name)
				}
				continue
			}
			e := &entry{name: prefixed, upstream: up, original: t.name, def: t.renamed(prefixed), live: l.ok}
			if _, dup := cat.byName[prefixed]; dup { // an upstream that lists a name twice: the first stays
				continue
			}
			cat.byName[prefixed] = e
			if l.ok {
				cat.listed = append(cat.listed, e)
			}
		}
	}
	return cat
}

// tool is one tool of an upstream's list, as the upstream gave it.
type tool struct {
	name string
	def  map[string]json.RawMessage
}

// renamed is t's definition under name, every other field as the upstream gave it.
func (t tool) renamed(name string) json.RawMessage {
	def := maps.Clone(t.def)
	def["name"], _ = json.Marshal(name)
	return answer.Encode(def)
}

// maxListPages bounds the pages of one upstream's list.
const maxListPages = 100

// Why an upstream is left out of a list: a closed set, for the audit's reason and the metric's label
// (§5). Each error's own text goes to the log only.
const (
	OmittedTimeout     = "timeout"     // its list took longer than ListTimeout
	OmittedUnavailable = "unavailable" // unreachable, an HTTP error, or no JSON-RPC answer
	OmittedError       = "error"       // it answered with a JSON-RPC error
	OmittedInvalid     = "invalid"     // its result is not a list of tools
	OmittedOverBound   = "over_bound"  // its list is over a byte, item or page bound
)

// listError is why an upstream's list failed, with its reason.
type listError struct {
	reason string
	err    error
}

func (e *listError) Error() string { return e.err.Error() }
func (e *listError) Unwrap() error { return e.err }

func failed(reason string, err error) error { return &listError{reason: reason, err: err} }

var errTooManyTools = errors.New("its tools/list is over the item bound")

// listTools reads u's whole tools list for req's caller, page by page, within ListTimeout and the
// bounds (#917 G7).
func (g *Gateway) listTools(req request, u Upstream) ([]tool, error) {
	ctx, cancel := context.WithTimeoutCause(req.r.Context(), g.c.ListTimeout, errors.New("its tools/list timed out"))
	defer cancel()
	sub := req
	sub.r = req.r.WithContext(ctx)
	c := conn{u: u, log: g.c.Log}
	var tools []tool
	params := map[string]json.RawMessage{}
	if meta, ok := req.params["_meta"]; ok { // the caller's protocol version, info and capabilities
		params["_meta"] = meta
	}
	for range maxListPages {
		res, err := c.send(sub, "tools/list", params, "", g.c.MaxListBytes)
		if err != nil {
			switch {
			case ctx.Err() != nil:
				return nil, failed(OmittedTimeout, context.Cause(ctx))
			case errors.Is(err, errOverLimit):
				return nil, failed(OmittedOverBound, err)
			}
			return nil, failed(OmittedUnavailable, err)
		}
		if res.Error != nil {
			return nil, failed(OmittedError, errors.New("it answered tools/list with an error"))
		}
		var page struct {
			Tools      []map[string]json.RawMessage `json:"tools"`
			NextCursor string                       `json:"nextCursor"`
		}
		if json.Unmarshal(res.Result, &page) != nil {
			return nil, failed(OmittedInvalid, errors.New("its tools/list result is not a list of tools"))
		}
		for _, d := range page.Tools {
			var name string
			if json.Unmarshal(d["name"], &name) != nil || name == "" {
				continue
			}
			tools = append(tools, tool{name: name, def: d})
		}
		if len(tools) > g.c.MaxListItems {
			return nil, failed(OmittedOverBound, errTooManyTools)
		}
		if page.NextCursor == "" {
			return tools, nil
		}
		params["cursor"], _ = json.Marshal(page.NextCursor)
	}
	return nil, failed(OmittedOverBound, fmt.Errorf("its tools/list is over %d pages", maxListPages))
}

// listKey keys an upstream's list by the caller and the upstream (§20); the resource is the
// gateway's own. A list is never shared between callers: cacheScope "public" is a later slice.
type listKey struct{ caller, upstream string }

// upstreamList is one caller's last list of one upstream.
type upstreamList struct {
	at    time.Time
	tools []tool
	ok    bool // the upstream answered it; else tools are its last good list, for calls only
}

// maxCachedLists bounds the cache; past it, lists older than an hour are dropped, then the oldest.
const maxCachedLists = 10000

// listCache is the callers' last lists, replica-local (ReplicaLocal).
type listCache struct {
	now func() time.Time
	mu  sync.Mutex
	m   map[listKey]*upstreamList
}

func newListCache(now func() time.Time) *listCache {
	return &listCache{now: now, m: map[listKey]*upstreamList{}}
}

func (c *listCache) get(k listKey) *upstreamList {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.m[k]
}

func (c *listCache) put(k listKey, l *upstreamList) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m[k] = l
	if len(c.m) <= maxCachedLists {
		return
	}
	var oldest listKey
	for key, v := range c.m {
		if c.now().Sub(v.at) > time.Hour {
			delete(c.m, key)
		} else if oldest == (listKey{}) || v.at.Before(c.m[oldest].at) {
			oldest = key
		}
	}
	if len(c.m) > maxCachedLists {
		delete(c.m, oldest)
	}
}

// onceSet reports each key's first time only.
type onceSet struct{ m sync.Map }

func (s *onceSet) first(key string) bool {
	_, seen := s.m.LoadOrStore(key, true)
	return !seen
}
