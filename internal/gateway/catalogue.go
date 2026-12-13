package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sync"
	"time"
)

// entry is one tool of the caller's visible catalogue (§20).
type entry struct {
	name     string          // prefixed, as the client sees it
	upstream string          // its upstream's name
	original string          // the upstream's own name
	def      json.RawMessage // the definition, under the prefixed name: written once, read by every list
}

// catalogue is what one caller may see (§20). Hiding happens only where it is built; lists, calls
// and (later) search, add-ons and groups only read it.
type catalogue struct {
	listed  []*entry          // of the upstreams that answered this list
	byName  map[string]*entry // listed, and the last good list of an upstream left out, for calls (§5)
	partial bool              // an upstream was left out
}

// lookup finds name by exact lookup, never by splitting it (§6).
func (c *catalogue) lookup(name string) (*entry, bool) {
	e, ok := c.byName[name]
	return e, ok
}

// toolName is the spec's tool name: 1 to 128 of [A-Za-z0-9_.-] (§6).
var toolName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

// catalogue builds req's caller's visible catalogue: each upstream's list, from the cache when it
// is fresh and fresh is false, merged under prefixed names. An upstream that cannot list is left out
// of the list, and its last good list still resolves calls.
func (g *Gateway) catalogue(req request, fresh bool) *catalogue {
	lists := make([]*upstreamList, len(g.conns))
	var wg sync.WaitGroup
	for i, c := range g.conns {
		key := listKey{caller: req.caller, upstream: c.name}
		cached := g.lists.get(key)
		if !fresh && cached != nil && time.Since(cached.at) < g.c.CacheFor {
			lists[i] = cached
			continue
		}
		wg.Go(func() {
			tools, err := g.listTools(req, c)
			l := &upstreamList{at: time.Now(), tools: tools, ok: err == nil}
			if err != nil {
				l.reason = err.Error()
				if cached != nil {
					l.tools = cached.tools // the last good list, for calls only
				}
				if g.c.Omitted != nil {
					g.c.Omitted(req.r, c.name, l.reason)
				}
				g.retry(req, c)
			}
			g.lists.put(key, l)
			lists[i] = l
		})
	}
	wg.Wait()
	cat := &catalogue{byName: map[string]*entry{}}
	for i, l := range lists {
		up := g.conns[i].name
		cat.partial = cat.partial || !l.ok
		for _, t := range l.tools {
			prefixed := up + "_" + t.name
			if !toolName.MatchString(prefixed) {
				if g.c.Hidden != nil {
					g.c.Hidden(req.r, up, t.name, "the prefixed name is not 1 to 128 of [A-Za-z0-9_.-]")
				}
				continue
			}
			if g.c.Visible != nil && !g.c.Visible(req.r, up, t.name) {
				continue // refused: missing from the catalogue, so missing from every list and call
			}
			if len(prefixed) > maxGroupedName && g.c.LongName != nil {
				if _, seen := g.warned.LoadOrStore(up+"\x00"+t.name, true); !seen {
					g.c.LongName(req.r, up, t.name)
				}
			}
			def := map[string]json.RawMessage{}
			_ = json.Unmarshal(t.def, &def)
			def["name"], _ = json.Marshal(prefixed)
			b, _ := json.Marshal(def)
			e := &entry{name: prefixed, upstream: up, original: t.name, def: b}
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
	def  json.RawMessage
}

// maxGroupedName is the longest tool name a tool group may list (ADR-0036 §23).
const maxGroupedName = 64

var errTooManyTools = errors.New("its list is over the item bound")

// listTools reads c's whole tools list for req's caller, page by page, within ListTimeout and the
// bounds (#917 G7).
func (g *Gateway) listTools(req request, c *conn) ([]tool, error) {
	ctx, cancel := context.WithTimeoutCause(req.r.Context(), g.c.ListTimeout, errors.New("the list timed out"))
	defer cancel()
	var tools []tool
	cursor := ""
	for page := 0; page < 100; page++ {
		params := json.RawMessage(`{}`)
		if cursor != "" {
			params, _ = json.Marshal(map[string]string{"cursor": cursor})
		}
		res, rpcErr, err := c.send(ctx, req, "tools/list", params, "", true)
		if err != nil {
			if cause := context.Cause(ctx); cause != nil && ctx.Err() != nil {
				return nil, cause
			}
			return nil, err
		}
		if rpcErr != nil {
			return nil, fmt.Errorf("it answered tools/list with an error")
		}
		var r struct {
			Tools      []json.RawMessage `json:"tools"`
			NextCursor string            `json:"nextCursor"`
		}
		if json.Unmarshal(res, &r) != nil {
			return nil, errors.New("its tools/list result is not a list of tools")
		}
		for _, d := range r.Tools {
			var t struct {
				Name string `json:"name"`
			}
			if json.Unmarshal(d, &t) != nil || t.Name == "" {
				continue
			}
			tools = append(tools, tool{name: t.Name, def: d})
		}
		if len(tools) > g.c.MaxListItems {
			return nil, errTooManyTools
		}
		if r.NextCursor == "" {
			return tools, nil
		}
		cursor = r.NextCursor
	}
	return nil, errTooManyTools
}

// listKey keys an upstream's list by the caller and the upstream (§20). SPIKE (#907): no
// cacheScope "public" sharing yet.
type listKey struct{ caller, upstream string }

type upstreamList struct {
	at     time.Time
	tools  []tool
	ok     bool
	reason string
}

type listCache struct {
	mu sync.Mutex
	m  map[listKey]*upstreamList
}

func newListCache() *listCache { return &listCache{m: map[listKey]*upstreamList{}} }

func (c *listCache) get(k listKey) *upstreamList {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.m[k]
}

// dropWhere drops every list whose key matches.
func (c *listCache) dropWhere(match func(listKey) bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k := range c.m {
		if match(k) {
			delete(c.m, k)
		}
	}
}

func (c *listCache) put(k listKey, l *upstreamList) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m[k] = l
}
