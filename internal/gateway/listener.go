package gateway

import (
	"context"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/byward-dev/byward/internal/mcpmessage"
	"github.com/byward-dev/byward/internal/resource"
)

// maxListenBytes bounds what one GET of a listener reads; past it, the listener opens another.
const maxListenBytes = 1 << 20

// listen starts s's GET listener, for caller, unless one runs, the upstream offers no GET stream, or
// Close began (ADR-0036 §3 as amended: the core holds one GET listener per legacy upstream session,
// to hear its list_changed, §10). end and forget stop it; it stops by itself once s is idle, its
// caller's token has expired or is revoked, or the upstream ended s, and the session's next request
// starts it again.
//
// key is s's key among st's sessions: caller for a session of this replica's own, adoptKey for one
// adopted from a 2025-11-25 client's session, which each replica that adopts it listens in (§3 as
// amended, P5-2).
func (st *upstreamState) listen(s *legacySession, key, caller string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.shut || s.listener != nil || s.noStream || st.heard == nil {
		return
	}
	ctx, cancel := context.WithCancel(own(st.lifetime))
	l := &listener{stop: cancel}
	s.listener = l
	st.listeners.Go(func() {
		defer st.unlisten(s, l)
		st.listening(ctx, s, key, caller)
	})
}

// listener is a running GET listener of a session.
type listener struct{ stop context.CancelFunc }

// unlisten stops l, s's listener, or whichever runs when l is nil.
func (st *upstreamState) unlisten(s *legacySession, l *listener) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if s.listener != nil && (l == nil || l == s.listener) {
		s.listener.stop()
		s.listener = nil
	}
}

// listening runs s's GET listener until ctx ends or listenable says it ends: each GET until
// listenable's next check, then another at once; a GET that fails or ends before it, another after a
// backoff from RetryFirst, doubling up to RetryMax while GETs fail in a row. A GET that held for
// RetryMax was no failure in a row.
func (st *upstreamState) listening(ctx context.Context, s *legacySession, key, caller string) {
	wait := st.retryFirst
	for {
		id, until, ok := st.listenable(s, key)
		if !ok {
			return
		}
		gctx, cancel := context.WithDeadline(ctx, until)
		began := time.Now()
		status, err := st.hear(gctx, s, id, func(k *Kind) { st.heard(caller, k) })
		checked := gctx.Err() != nil // the GET ran until the next check
		cancel()
		if time.Since(began) >= st.retryMax {
			wait = st.retryFirst
		}
		switch {
		case ctx.Err() != nil:
			return
		case status == http.StatusMethodNotAllowed: // 2025-11-25: a server that offers no GET stream
			st.mu.Lock()
			s.noStream = true
			st.mu.Unlock()
			return
		case status == http.StatusNotFound && s.id != "": // it ended s: the session's next request opens another (send)
			return
		case checked:
			wait = st.retryFirst
			continue
		}
		st.c.log.Info("a gateway upstream session's GET listener failed", "upstream", st.c.u.Name, "status", status, "error", fmt.Sprint(err))
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		wait = min(2*wait, st.retryMax)
	}
}

// listenable reports whether s's listener goes on, with the identity its next GET carries and when
// it checks again: not once s is no longer st's session under key, nor once s is idle past idleFor, which
// ends s, nor once the newest identity of its caller has expired or is revoked, as a retry ends
// (retry.go). Revocation is asked before each GET: a GET held open meanwhile ends at the next check.
func (st *upstreamState) listenable(s *legacySession, key string) (*resource.Identity, time.Time, bool) {
	st.mu.Lock()
	now := st.now()
	if st.sessions[key] != s {
		st.mu.Unlock()
		return nil, time.Time{}, false
	}
	idleAt := s.used.Add(st.idleFor)
	if s.inUse == 0 && !now.Before(idleAt) {
		delete(st.sessions, key)
		st.mu.Unlock()
		st.closeLater([]*legacySession{s})
		return nil, time.Time{}, false
	}
	id := s.identity
	st.mu.Unlock()
	if id != nil && (!id.ExpiresAt.IsZero() && !now.Before(id.ExpiresAt) || st.revoked != nil && st.revoked(*id)) {
		return nil, time.Time{}, false
	}
	next := idleAt
	if id != nil && !id.ExpiresAt.IsZero() && id.ExpiresAt.Before(next) {
		next = id.ExpiresAt
	}
	if !next.After(now) { // in use past its idle time: checked again one idle time on
		next = now.Add(st.idleFor)
	}
	return id, time.Now().Add(next.Sub(now)), true
}

var errGETEnded = errors.New("its GET stream ended")

// hear holds one GET in s, with id's identity, and hands heard the kind of each list_changed the
// upstream sends on it, until the GET ends. It returns the GET's status, 0 for none.
func (st *upstreamState) hear(ctx context.Context, s *legacySession, id *resource.Identity, heard func(*Kind)) (int, error) {
	if id != nil {
		ctx = resource.WithIdentity(ctx, *id)
	}
	sub, err := legacyRequest(ctx, s, http.MethodGet, nil)
	if err != nil {
		return 0, err
	}
	sub.Header.Set("Accept", "text/event-stream")
	gctx, cancel := context.WithCancel(sub.Context())
	sw := newStream(maxListenBytes)
	done := make(chan struct{})
	go func() {
		defer close(done)
		sw.end(st.c.serve(sw, sub.WithContext(gctx)))
	}()
	defer func() {
		sw.abandon()
		cancel()
		<-done
	}()
	<-sw.ready
	if sw.status != http.StatusOK {
		return sw.status, nil
	}
	if ct, _, _ := mime.ParseMediaType(sw.header.Get("Content-Type")); ct != "text/event-stream" {
		return sw.status, fmt.Errorf("it answered the GET with %q, not an event stream", ct)
	}
	err = eachEvent(sw, func(msg []byte) bool {
		e, err := mcpmessage.ParseEnvelope(msg)
		if err != nil || e.Kind() != mcpmessage.KindNotification {
			return true // a request on this stream is never answered: byward declared no capability (§3)
		}
		noun, ok := strings.CutPrefix(e.Method, "notifications/")
		noun, ok2 := strings.CutSuffix(noun, "/list_changed")
		if k := kindNamed(noun); ok && ok2 && k != nil {
			heard(k)
		}
		return true
	})
	if err == nil {
		err = errGETEnded
	}
	return sw.status, err
}
