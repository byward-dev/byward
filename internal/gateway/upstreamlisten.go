package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/byward-dev/byward/internal/mcpmessage"
	"github.com/byward-dev/byward/internal/resource"
)

// upstreamListen is a caller's subscriptions/listen to one 2026-07-28 upstream (ADR-0036 §10 as
// amended): it is held while the caller has a client stream open on this replica, a 2026-07-28 listen
// or a 2025-11-25 GET stream, and hears the upstream's list changes for the caller's lists.
type upstreamListen struct {
	holds  int               // the caller's client streams on this replica that hold it
	id     resource.Identity // the newest identity of the caller's streams; holds no credential
	authed bool              // the caller has an identity: without authentication, none
	stop   context.CancelFunc
}

// upstreamListenParams are the params of an upstream listen: every list change byward tells clients
// of (listenKeys), with the _meta of byward's own requests, never a client's (#1168): what one
// client's stream asked for is not what the next one asks.
var upstreamListenParams = map[string]json.RawMessage{
	"notifications": json.RawMessage(`{"toolsListChanged":true,"promptsListChanged":true,"resourcesListChanged":true}`),
	"_meta":         modernParams(nil, sessionState{})["_meta"],
}

// errListenEnded is an upstream listen that ended without an error of its own.
var errListenEnded = errors.New("its listen ended")

// holdListens holds req's caller's upstream listens while one of its client streams is open: one to
// each 2026-07-28 HTTP upstream that serves the caller, started by its first stream and stopped by
// the last one's release. A caller holds one listen per upstream however many streams it opens.
func (g *Gateway) holdListens(req request) (release func()) {
	var releases []func()
	for _, u := range g.c.Upstreams {
		if g.c.Serves != nil && !g.c.Serves(req.r, u.Name) {
			continue
		}
		releases = append(releases, u.st.holdListen(req))
	}
	return func() {
		for _, r := range releases {
			r()
		}
	}
}

// holdListen holds req's caller's listen to the upstream, starting it unless it runs, and returns
// its release. A stdio upstream gets none, as it gets no GET listener (listener.go): its list changes
// reach clients when their lists expire. Nor does an upstream that refused a listen within eraFor,
// nor any once Close began.
func (st *upstreamState) holdListen(req request) (release func()) {
	id, authed := resource.IdentityFrom(req.r.Context())
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.shut || st.heard == nil || st.c.u.stdio() || !st.noListenAt.IsZero() && st.now().Sub(st.noListenAt) < st.eraFor {
		return func() {}
	}
	l := st.listens[req.caller]
	if l == nil {
		base := context.WithoutCancel(req.r.Context()) // the caller's identity, past the stream that started it
		if st.detach != nil {
			base = st.detach(base)
		}
		ctx, cancel := context.WithCancel(own(base))
		stop := context.AfterFunc(st.lifetime, cancel)
		l = &upstreamListen{id: id, authed: authed, stop: func() { stop(); cancel() }}
		st.listens[req.caller] = l
		sub := req
		sub.r = req.r.WithContext(ctx)
		st.listeners.Go(func() {
			defer st.unhold(req.caller, l)
			st.listenUpstream(ctx, sub, l)
		})
	} else if id.ExpiresAt.After(l.id.ExpiresAt) {
		l.id = id
	}
	l.holds++
	released := false
	return func() {
		st.mu.Lock()
		defer st.mu.Unlock()
		if released {
			return
		}
		released = true
		if l.holds--; l.holds == 0 {
			st.endListen(req.caller, l)
		}
	}
}

// unhold forgets l once it ends of itself.
func (st *upstreamState) unhold(caller string, l *upstreamListen) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.endListen(caller, l)
}

// endListen stops l, the caller's listen, and forgets it unless another took its place. st.mu is held.
func (st *upstreamState) endListen(caller string, l *upstreamListen) {
	l.stop()
	if st.listens[caller] == l {
		delete(st.listens, caller)
	}
}

// listenUpstream runs l, req's caller's listen to the upstream, until ctx ends, the upstream is no
// longer a 2026-07-28 one, refuses listens, or the caller's newest token has expired or is revoked:
// that is asked before each listen and every keepAlive while one is open. A listen that ends or fails
// is opened again after a backoff from RetryFirst, doubling up to RetryMax while listens fail in a row
// (backoff); one that held for RetryMax was no failure in a row.
func (st *upstreamState) listenUpstream(ctx context.Context, req request, l *upstreamListen) {
	wait := newBackoff(st.retryFirst, st.retryMax)
	for {
		if _, _, ok := st.acting(l); !ok {
			return
		}
		legacy, err := st.isLegacy(st.c, req)
		if err == nil && legacy { // a 2025-11-25 upstream: its sessions' GET listeners hear it (listener.go)
			return
		}
		began := time.Now()
		refused := false
		if err == nil {
			refused, err = st.listenOnce(ctx, req, l)
		}
		switch {
		case ctx.Err() != nil:
			return
		case refused:
			st.mu.Lock()
			st.noListenAt = st.now()
			st.mu.Unlock()
			st.c.log.Info("a gateway upstream refused subscriptions/listen; its list changes reach clients when their lists expire", "upstream", st.c.u.Name)
			return
		}
		if time.Since(began) >= st.retryMax {
			wait.reset()
		}
		st.c.log.Info("a gateway upstream's listen ended", "upstream", st.c.u.Name, "error", fmt.Sprint(err))
		if !pause(ctx, wait.failed()) {
			return
		}
	}
}

// acting is the newest identity of l's caller, and whether byward still acts for it: it has not
// ended (ended). Without authentication, there is none, and byward acts.
func (st *upstreamState) acting(l *upstreamListen) (id resource.Identity, authed, ok bool) {
	st.mu.Lock()
	id, authed = l.id, l.authed
	st.mu.Unlock()
	return id, authed, !authed || !ended(id, st.now(), st.revoked)
}

// listenOnce holds one subscriptions/listen to the upstream for req's caller and hands heard the kind
// of each list change the upstream sends on it, until it ends, ctx ends, or acting says byward no
// longer acts for the caller. refused is the upstream refusing listens: HTTP 404 or 405, or a JSON-RPC
// "Method not found".
func (st *upstreamState) listenOnce(ctx context.Context, req request, l *upstreamListen) (refused bool, err error) {
	if id, authed, _ := st.acting(l); authed { // the newest: a stream opened with a newer token than the first's
		req.r = req.r.WithContext(resource.WithIdentity(ctx, id))
	}
	sub, err := st.c.request(req, "subscriptions/listen", upstreamListenParams, "")
	if err != nil {
		return false, err
	}
	lctx, cancel := context.WithCancel(sub.Context()) // ctx's, through subContext
	defer cancel()
	sub = sub.WithContext(lctx)
	sw := newStream(maxListenBytes)
	done := make(chan struct{})
	go func() {
		defer close(done)
		sw.end(st.c.serve(sw, sub))
	}()
	watch := make(chan struct{})
	go func() { // the deny list is asked every keepAlive while the listen is open, as a client's stream asks it
		t := time.NewTicker(st.keepAlive)
		defer t.Stop()
		for {
			select {
			case <-watch:
				return
			case <-t.C:
				if _, _, ok := st.acting(l); !ok {
					cancel()
					return
				}
			}
		}
	}()
	defer func() {
		close(watch)
		sw.abandon()
		cancel()
		<-done
	}()
	<-sw.ready
	switch sw.status {
	case http.StatusOK:
	case http.StatusNotFound, http.StatusMethodNotAllowed:
		return true, nil
	default:
		return false, fmt.Errorf("it answered HTTP %d", sw.status)
	}
	ct, _, _ := mime.ParseMediaType(sw.header.Get("Content-Type"))
	if ct == "application/json" {
		res, err := readAnswer(ct, sw, subID, nil)
		switch {
		case err != nil:
			return false, err
		case res.Error == nil: // completed at once, as a server that holds no listen does
			return false, errListenEnded
		}
		return methodNotFound(res.Error), fmt.Errorf("it answered the listen with %s", res.Error)
	}
	if ct != "text/event-stream" {
		return false, fmt.Errorf("it answered the listen with %q, not an event stream", ct)
	}
	err = eachEvent(sw, func(msg []byte) bool {
		e, err := mcpmessage.ParseEnvelope(msg)
		if err != nil {
			return true
		}
		switch e.Kind() {
		case mcpmessage.KindResponse: // the listen's own answer: its completion, or an error
			if methodNotFound(e.Error) {
				refused = true
			}
			return false
		case mcpmessage.KindNotification:
			noun, ok := strings.CutPrefix(e.Method, "notifications/")
			noun, ok2 := strings.CutSuffix(noun, "/list_changed")
			if k := kindNamed(noun); ok && ok2 && k != nil {
				st.heard(req.caller, k)
			}
		}
		return true // the acknowledgement, other notifications and any request: a listen carries none byward answers
	})
	if refused {
		return true, nil
	}
	if err == nil {
		err = errListenEnded
	}
	return false, err
}

// methodNotFound reports whether a JSON-RPC error is "Method not found".
func methodNotFound(raw json.RawMessage) bool {
	var e struct {
		Code int `json:"code"`
	}
	return raw != nil && json.Unmarshal(raw, &e) == nil && e.Code == mcpmessage.CodeMethodNotFound
}
