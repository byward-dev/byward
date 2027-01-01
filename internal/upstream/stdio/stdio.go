//go:build linux || darwin

// Package stdio is the stdio upstream: it spawns upstream processes, one per key the caller
// chooses (an MCP session or a user, ADR-0003), and relays newline-delimited JSON-RPC to and from
// them as bytes. Each process gets only an env allowlist, operator env and the user's identity
// (ADR-0016 §6); its stderr is logged line by line (ADR-0021 §6). Linux and macOS only.
package stdio

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/byward-dev/byward/internal/isolation"
	"github.com/byward-dev/byward/internal/replica"
	"github.com/byward-dev/byward/internal/tokensocket"
)

// Defaults (docs/quality-lenses.md "Default budgets").
const (
	DefaultIdleTimeout     = 30 * time.Minute
	DefaultSpawnTimeout    = 30 * time.Second
	DefaultKillGrace       = 5 * time.Second
	DefaultMaxMessageBytes = 64 << 20
	DefaultMaxProcesses    = 64
	DefaultMaxPerUser      = 8
)

var (
	// ErrUserMismatch is returned when a key already has a process serving another user: an
	// upstream process never serves more than one user (ADR-0003 §2).
	ErrUserMismatch = errors.New("stdio: key is bound to another user")
	// ErrClosed is returned by Get after Shutdown or Kill.
	ErrClosed = errors.New("stdio: manager is shut down")
	// errNotFound is returned by leaseKey when the key has no live process.
	errNotFound = errors.New("stdio: no process for key")
	// errBusy is returned by Get when a process cap is reached and no idle process can be evicted
	// (ADR-0003 §5).
	errBusy = errors.New("stdio: process cap reached")
)

// Config describes one stdio upstream.
type Config struct {
	Name    string   // upstream name, for logs
	Command []string // argv; never run through a shell
	// Env is the operator env, treated as secret: the proxy puts none of its values in an error or a
	// log (security invariant 2). What the upstream itself writes to stderr is logged as written.
	Env map[string]string // values may contain SessionDirPlaceholder

	IdleTimeout     time.Duration // no stdin or stdout traffic (countsAsTraffic) for this long stops the process
	SpawnTimeout    time.Duration // the exec start must finish within this
	KillGrace       time.Duration // wait after closing stdin, and again after SIGTERM
	MaxMessageBytes int           // longest stdout line; a longer one stops the process
	TempDir         string        // parent of session directories; default os.TempDir()
	// Pool is the caps this upstream shares with others (ADR-0035 §7); nil gives it a Pool of its
	// own with the default caps.
	Pool *Pool
	// Resource is the protected resource the upstream serves, whose cap in the Pool (CapResource)
	// counts the live processes of all its upstreams together (ADR-0036 §14): "" for the flat
	// settings' one.
	Resource string
	// StreamIdleTimeout lets the caps evict a process whose only leases are streams (a legacy GET, a
	// subscriptions/listen) once it has had no such traffic for this long; 0 never does,
	// so such a process is kept however long it stays quiet.
	StreamIdleTimeout time.Duration

	Log   *slog.Logger
	Clock Clock
	// LookupEnv reads the proxy's own environment; default os.LookupEnv.
	LookupEnv func(string) (string, bool)
	// Evicted is told about each process stopped to make room under a cap; may be nil.
	Evicted func(Eviction)
	// DownstreamToken, when set, gives every process a token socket
	// (tokensocket.EnvDownstreamTokenSocket in its environment, in its own session directory) on which
	// the process and its descendants ask for a downstream API token for its user. It is called with
	// the identity of the request that leased the process last, whose grant the token is exchanged
	// for (ADR-0017).
	DownstreamToken func(ctx context.Context, id Identity) tokensocket.DownstreamToken
	// Isolation, when set, confines every process with Landlock (ADR-0003 as amended for #182).
	Isolation *Isolation
	// Reaper, when set, registers every process started and ends, at Shutdown, the descendants that
	// left their process group (#1183). Every Manager of a process shares the one Reaper.
	Reaper *Reaper
}

// Eviction is one process stopped to make room under a cap.
type Eviction struct {
	ID          Identity // whom the process served
	Reason      string   // "user_cap" (the user's own cap), "resource_cap" (its resource's) or "upstream_cap" (overall)
	OpenStreams int      // the streams the stop ends; 0 for an idle process
}

// Pool is the process table several stdio upstreams share, and its caps (ADR-0035 §7): the
// per-user cap and the overall cap count the processes of every Manager made with it, and a
// resource's cap those of every Manager of that resource (Config.Resource). A process counts until
// it has exited, so a stopping one still holds its slot.
type Pool struct {
	mu                       sync.Mutex // every Manager's of the pool, too
	maxProcesses, maxPerUser int
	maxForResource           map[string]int      // by Config.Resource; absent: no cap of its own
	procs                    map[procKey]*entry  // by Manager and key; an evicted entry leaves at once
	live                     map[*entry]struct{} // every entry holding a cap slot, until its process has exited
	backlog                  *backlog            // what byward holds of every process's messages
}

// ReplicaLocal declares the stdio upstreams' state that lives on one replica only, by the field
// that holds it (ADR-0036 §10): a user's processes live on the replica that started them (ADR-0007
// §4), so the PostgreSQL store is refused beside a stdio upstream. A walk (internal/server) checks
// that every field of Pool, Manager and Bridge is declared or holds configuration only.
var ReplicaLocal = map[string]replica.Local{
	"Pool.procs":   {Holds: "each user's upstream processes, by upstream and key (ADR-0003)", Across: replica.OneReplica},
	"Pool.live":    {Holds: "every process holding a cap slot until it has exited (ADR-0035 §7)", Across: "each replica caps its own processes"},
	"Pool.backlog": {Holds: "the bytes of the processes' messages on their way to clients (#1324)", Across: "each replica bounds its own memory"},
	"Manager.closed": {Holds: "whether the upstream's Shutdown or Kill began",
		Across: "each replica stops its own processes"},
	"Bridge.sessions": {Holds: "the legacy-era sessions, each a process of its own (ADR-0003 §3)", Across: replica.OneReplica},
	"Bridge.users":    {Holds: "the modern-era connections to each user's process", Across: replica.OneReplica},
	"Bridge.eras":     {Holds: "whether each user's processes speak the modern era, as their own probe found", Across: "each replica probes its own processes"},
	"Bridge.next":     {Holds: "the proxy's request ids and tokens toward the processes", Across: "unique on one replica, and used toward its own processes only"},
	"Bridge.draining": {Holds: "whether Drain began", Across: "each replica drains its own streams"},
}

// procKey is a process's place in the pool: two upstreams may use the same key.
type procKey struct {
	m   *Manager
	key string
}

// NewPool returns a Pool with these caps; one at most 0 takes its default.
func NewPool(maxProcesses, maxPerUser int) *Pool {
	if maxProcesses <= 0 {
		maxProcesses = DefaultMaxProcesses
	}
	if maxPerUser <= 0 {
		maxPerUser = DefaultMaxPerUser
	}
	return &Pool{maxProcesses: maxProcesses, maxPerUser: maxPerUser, maxForResource: map[string]int{}, procs: map[procKey]*entry{}, live: map[*entry]struct{}{}, backlog: newBacklog(maxBacklog)}
}

// CapResource caps the live processes of resource's upstreams, all of them together, between the
// user's cap and the overall one (audit reason resource_cap); max at most 0 sets no cap of its own.
// Set before the pool's first process starts.
func (p *Pool) CapResource(resource string, max int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if max <= 0 {
		delete(p.maxForResource, resource)
		return
	}
	p.maxForResource[resource] = max
}

// ResourceCap is resource's cap (CapResource), 0 for none.
func (p *Pool) ResourceCap(resource string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.maxForResource[resource]
}

// Caps are the pool's overall cap and its per-user cap.
func (p *Pool) Caps() (maxProcesses, maxPerUser int) { return p.maxProcesses, p.maxPerUser }

// Len is the number of processes of every upstream of the pool that are starting, running or stopping.
func (p *Pool) Len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.live)
}

// Manager owns the upstream processes of one stdio upstream.
type Manager struct {
	cfg   Config
	cmd   command
	log   *slog.Logger
	start func(*exec.Cmd) error // (*exec.Cmd).Start; tests slow it down or fail it

	pool   *Pool
	mu     *sync.Mutex // the pool's
	closed bool
}

type entry struct {
	m        *Manager      // whose process it is
	key      string        // its key in m's upstream
	id       Identity      // whom the process was started for; never changes
	latest   Identity      // the same user, as of the request that leased the process last; under m.mu
	ready    chan struct{} // closed when the spawn finished
	p        *Process
	err      error
	leases   int       // open leases; a leased process is evicted only as a quiet stream holder
	streams  int       // of those, the streams (a legacy GET, a subscriptions/listen)
	lastUsed time.Time // when the last lease ended, for least-recently-used eviction
	evicted  bool
}

// New validates cfg, including that the command exists, and returns a Manager.
func New(cfg Config) (*Manager, error) {
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = DefaultIdleTimeout
	}
	if cfg.SpawnTimeout <= 0 {
		cfg.SpawnTimeout = DefaultSpawnTimeout
	}
	if cfg.KillGrace <= 0 {
		cfg.KillGrace = DefaultKillGrace
	}
	if cfg.MaxMessageBytes <= 0 {
		cfg.MaxMessageBytes = DefaultMaxMessageBytes
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.Clock == nil {
		cfg.Clock = realClock{}
	}
	if cfg.LookupEnv == nil {
		cfg.LookupEnv = os.LookupEnv
	}
	if cfg.Evicted == nil {
		cfg.Evicted = func(Eviction) {}
	}
	cmd, err := newCommand(cfg.Command, cfg.Env, cfg.LookupEnv)
	if err != nil {
		return nil, err
	}
	if cfg.Isolation != nil {
		if err := cfg.Isolation.check(cmd.env); err != nil {
			return nil, err
		}
		// The launcher takes only absolute paths: a relative command or TMPDIR would fail every start.
		if err := cmd.makeAbsolute(); err != nil {
			return nil, err
		}
		if cfg.TempDir == "" {
			cfg.TempDir = os.TempDir()
		}
		if cfg.TempDir, err = filepath.Abs(cfg.TempDir); err != nil {
			return nil, fmt.Errorf("stdio: temporary directory: %w", err)
		}
	}
	if cfg.DownstreamToken != nil { // at startup, not as a 502 on every request
		if err := checkTempDirFitsTokenSocket(cfg.TempDir); err != nil {
			return nil, err
		}
	}
	pool := cfg.Pool
	if pool == nil {
		pool = NewPool(0, 0)
	}
	return &Manager{cfg: cfg, cmd: cmd, log: cfg.Log.With("upstream", cfg.Name), start: (*exec.Cmd).Start,
		pool: pool, mu: &pool.mu}, nil
}

// leaseKind is what a lease is for. A request lease keeps its process from eviction until it is
// released; a stream lease (a legacy GET stream, a subscriptions/listen) does so only while the
// process has had traffic within StreamIdleTimeout.
type leaseKind bool

const (
	requestLease leaseKind = false
	streamLease  leaseKind = true
)

// Get returns the live process for key, spawning one for id if there is none, with a request
// lease: the process is not evicted until release is called. A key bound to another user fails
// with ErrUserMismatch; a full cap with nothing to evict (nothing idle, nor held only by quiet
// streams) fails with errBusy. A process that is stopping is waited for, within ctx, and replaced.
// A ctx that has ended starts no process and evicts none; a running one is still leased to it.
func (m *Manager) Get(ctx context.Context, key string, id Identity) (p *Process, release func(), err error) {
	return m.get(ctx, key, id, requestLease)
}

// get is Get with a lease of the given kind.
func (m *Manager) get(ctx context.Context, key string, id Identity, kind leaseKind) (p *Process, release func(), err error) {
	if err := id.validate(); err != nil {
		return nil, nil, err
	}
	for {
		m.mu.Lock()
		if m.closed {
			m.mu.Unlock()
			return nil, nil, ErrClosed
		}
		e, ok := m.pool.procs[procKey{m, key}]
		if !ok {
			if err := ctx.Err(); err != nil { // a request that has ended makes no room: it evicts nobody (#551)
				m.mu.Unlock()
				return nil, nil, err
			}
			wait, err := m.pool.admitLocked(m, id)
			if err != nil {
				m.mu.Unlock()
				return nil, nil, err
			}
			if wait != nil {
				m.mu.Unlock()
				if err := m.awaitExit(ctx, wait); err != nil {
					return nil, nil, err
				}
				continue
			}
			e = &entry{m: m, key: key, id: id, latest: id, ready: make(chan struct{}), leases: 1}
			if kind == streamLease {
				e.streams = 1
			}
			m.pool.procs[procKey{m, key}] = e
			m.pool.live[e] = struct{}{}
			m.mu.Unlock()
			p, err := m.spawn(ctx, id, func() { m.forget(e) }, m.latest(e))
			m.mu.Lock() // decideLocked reads e.p under the pool's lock
			e.p, e.err = p, err
			m.mu.Unlock()
			close(e.ready)
			if e.err != nil {
				m.forget(e)
				return nil, nil, e.err
			}
			e.p.hold() // the spawning Get holds the first lease
			return e.p, m.releaser(e, kind), nil
		}
		m.mu.Unlock()
		if e.id.user() != id.user() {
			return nil, nil, ErrUserMismatch
		}
		p, release, err := m.lease(ctx, e, id, kind)
		if errors.Is(err, errNotFound) {
			continue // that spawn failed or the process exited; try our own
		}
		if err == nil && p.isStopping() {
			// It keeps its key until it has exited, and refuses every Send: wait, then start anew.
			release()
			if err := m.awaitExit(ctx, e); err != nil {
				return nil, nil, err
			}
			continue
		}
		return p, release, err
	}
}

// leaseKey leases the live process for key without spawning one, with a lease of the given kind as in
// get, and returns its release. No process, or one that is stopping, fails with errNotFound; one
// serving another user with ErrUserMismatch.
func (m *Manager) leaseKey(ctx context.Context, key string, id Identity, kind leaseKind) (func(), error) {
	m.mu.Lock()
	e, ok := m.pool.procs[procKey{m, key}]
	m.mu.Unlock()
	if !ok {
		return nil, errNotFound
	}
	if e.id.user() != id.user() {
		return nil, ErrUserMismatch
	}
	p, release, err := m.lease(ctx, e, id, kind)
	if err == nil && p.isStopping() {
		// Not in lease: Get would spin on a stopping entry that still holds its key.
		release()
		return nil, errNotFound
	}
	return release, err
}

// lease waits for e's spawn and leases its process for id, whose request it serves next;
// errNotFound when the spawn failed or the process has exited. ctx bounds only the wait: a process
// already started is leased even to a request that has ended, whose Send then refuses it, so that
// request is answered the same way whenever it ended (#529).
func (m *Manager) lease(ctx context.Context, e *entry, id Identity, kind leaseKind) (*Process, func(), error) {
	select {
	case <-e.ready:
	default:
		select {
		case <-e.ready:
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		}
	}
	if e.err != nil {
		return nil, nil, errNotFound
	}
	select {
	case <-e.p.Done():
		m.forget(e)
		return nil, nil, errNotFound
	default:
	}
	m.mu.Lock()
	if e.evicted || m.pool.procs[procKey{m, e.key}] != e {
		m.mu.Unlock()
		return nil, nil, errNotFound
	}
	e.leases++
	if kind == streamLease {
		e.streams++
	}
	e.latest = id // the same user; its latest grant is the one the downstream token is for
	m.mu.Unlock()
	e.p.hold()
	return e.p, m.releaser(e, kind), nil
}

// latest is the identity of the request that leased e's process last.
func (m *Manager) latest(e *entry) func() Identity {
	return func() Identity {
		m.mu.Lock()
		defer m.mu.Unlock()
		return e.latest
	}
}

func (m *Manager) releaser(e *entry, kind leaseKind) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			m.mu.Lock()
			e.leases--
			if kind == streamLease {
				e.streams--
			}
			e.lastUsed = m.cfg.Clock.Now()
			m.mu.Unlock()
			e.p.unhold()
		})
	}
}

// admitLocked lets m start a process for id now, or says which process to wait for first: it
// decides, then carries out an eviction the decision chose. Callers hold p.mu.
func (p *Pool) admitLocked(m *Manager, id Identity) (wait *entry, err error) {
	a, err := p.decideLocked(m, id)
	if err != nil || a.victim == nil {
		return a.wait, err
	}
	p.evictLocked(a.victim, a.tier)
	return a.victim, nil // its slot frees once it has exited
}

// admission is what decideLocked chose: nothing to do (both nil), a process already stopping to
// wait for, or one to evict, reported for tier.
type admission struct {
	wait, victim *entry
	tier         capTier
}

// decideLocked decides whether m may start a process for id now, and changes nothing. Three caps
// count the pool's processes: the user's own, counted across the pool; m's resource's, counted
// across its upstreams (CapResource); and the pool's overall cap. Where several are full, the candidates are the
// processes that free a slot under each of them, such as the user's own processes of this
// resource, so one eviction makes the room; only when none of those can go are the candidates those
// of the first full cap alone, in that order, and then only if every other full cap has a candidate
// too, so no eviction is spent on a start the next cap would refuse. A candidate that is already
// stopping is waited for; otherwise the least recently used idle one is evicted and waited for. Only
// when no candidate is idle may one held by streams alone, quiet for its upstream's
// StreamIdleTimeout, be evicted: the one quiet longest. Nothing to wait for fails with errBusy. The
// eviction is reported for the first full cap. Callers hold p.mu.
func (p *Pool) decideLocked(m *Manager, id Identity) (admission, error) {
	user := id.user()
	mine, ours := 0, 0
	for e := range p.live {
		if e.id.user() == user {
			mine++
		}
		if e.m.cfg.Resource == m.cfg.Resource {
			ours++
		}
	}
	var full []capTier // in order
	if mine >= p.maxPerUser {
		full = append(full, capUser)
	}
	if max := p.maxForResource[m.cfg.Resource]; max > 0 && ours >= max {
		full = append(full, capResource)
	}
	if len(p.live) >= p.maxProcesses {
		full = append(full, capOverall)
	}
	if len(full) == 0 {
		return admission{}, nil
	}
	frees := func(t capTier, e *entry) bool { // whether e's exit frees a slot under t
		switch t {
		case capUser:
			return e.id.user() == user
		case capResource:
			return e.m.cfg.Resource == m.cfg.Resource
		}
		return true
	}
	now := m.cfg.Clock.Now()
	tier := full[0]
	wait, victim := p.victimLocked(now, func(e *entry) bool {
		for _, t := range full {
			if !frees(t, e) {
				return false
			}
		}
		return true
	})
	if wait == nil && victim == nil && len(full) > 1 {
		for _, t := range full[1:] {
			if w, v := p.victimLocked(now, func(e *entry) bool { return frees(t, e) }); w == nil && v == nil {
				return admission{}, errBusy // evicting for the first cap would not make room under this one
			}
		}
		wait, victim = p.victimLocked(now, func(e *entry) bool { return frees(tier, e) })
	}
	if wait == nil && victim == nil {
		return admission{}, errBusy
	}
	return admission{wait: wait, victim: victim, tier: tier}, nil
}

// evictLocked stops victim to make room under tier: it leaves its key at once and keeps its slot
// until it has exited. Its own upstream's Evicted is told, which may be another of the pool's.
// Callers hold p.mu.
func (p *Pool) evictLocked(victim *entry, tier capTier) {
	openStreams := victim.streams
	victim.evicted = true
	if k := (procKey{victim.m, victim.key}); p.procs[k] == victim {
		delete(p.procs, k)
	}
	auditReason, logReason := "upstream_cap", stopEvictedUpstreamCap
	switch tier {
	case capUser:
		auditReason, logReason = "user_cap", stopEvictedUserCap
	case capResource:
		auditReason, logReason = "resource_cap", stopEvictedResourceCap
	}
	evicted := victim.m.cfg.Evicted
	go func() { // outside p.mu: retire takes the process lock, and Evicted may log or audit
		victim.p.retire(logReason)
		evicted(Eviction{ID: victim.id, Reason: auditReason, OpenStreams: openStreams})
	}()
}

// victimLocked chooses among the pool's processes that candidate accepts: one already stopping to
// wait for; else the least recently used idle one; else, held by streams alone and quiet for
// StreamIdleTimeout at now, the one quiet longest. Both nil: nothing can make room. Callers hold
// p.mu.
func (p *Pool) victimLocked(now time.Time, candidate func(*entry) bool) (wait, victim *entry) {
	var quiet *entry
	var quietSince time.Time
	for e := range p.live {
		if !candidate(e) {
			continue
		}
		if e.evicted || (e.p != nil && e.p.isStopping()) {
			return e, nil
		}
		if e.p == nil {
			continue // spawning
		}
		if e.leases > 0 {
			if since, ok := quietStreamsLocked(e, now); ok && (quiet == nil || since.Before(quietSince)) {
				quiet, quietSince = e, since
			}
			continue // in use
		}
		if victim == nil || e.lastUsed.Before(victim.lastUsed) {
			victim = e
		}
	}
	if victim == nil {
		victim = quiet
	}
	return nil, victim
}

// quietStreamsLocked reports whether e is held by streams alone and has had no traffic for its own
// upstream's StreamIdleTimeout, and since when it has been quiet. Callers hold the pool's lock.
func quietStreamsLocked(e *entry, now time.Time) (time.Time, bool) {
	idle := e.m.cfg.StreamIdleTimeout
	if idle <= 0 || e.streams != e.leases {
		return time.Time{}, false
	}
	since := e.p.lastTraffic()
	return since, now.Sub(since) >= idle
}

// capTier is a cap decideLocked may find full, in the order it reports them.
type capTier int

const (
	capUser     capTier = iota // the user's own, across the pool
	capResource                // m's resource's, across its upstreams (CapResource)
	capOverall                 // the pool's
)

// awaitExit waits until e's process has exited, or ctx ends.
func (m *Manager) awaitExit(ctx context.Context, e *entry) error {
	select {
	case <-e.ready:
	case <-ctx.Done():
		return ctx.Err()
	}
	if e.p == nil {
		return nil
	}
	select {
	case <-e.p.Done():
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Stop starts a graceful stop of the process for key, if any.
func (m *Manager) Stop(key string) {
	m.mu.Lock()
	e, ok := m.pool.procs[procKey{m, key}]
	m.mu.Unlock()
	if !ok {
		return
	}
	<-e.ready
	if e.p != nil {
		e.p.retire(stopClosed)
	}
}

// Len is the number of this upstream's processes that are starting, running or stopping.
func (m *Manager) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.entriesLocked())
}

// entriesLocked are this upstream's entries that hold a cap slot. Callers hold m.mu.
func (m *Manager) entriesLocked() []*entry {
	var out []*entry
	for e := range m.pool.live {
		if e.m == m {
			out = append(out, e)
		}
	}
	return out
}

// Shutdown stops every process and waits for them, or for ctx. Get fails afterwards. With a
// Reaper, it then kills the descendants that left their process group and waits for them (#1183):
// each became byward's child when its parent ended, before Done. When ctx ends first, every process
// still there is killed with its group (SIGKILL), and with a Reaper every child of byward (killAllNow), so none
// outlives the proxy on a host but what that misses; their exits are not waited for.
func (m *Manager) Shutdown(ctx context.Context) error {
	m.mu.Lock()
	m.closed = true
	entries := m.entriesLocked()
	m.mu.Unlock()
	giveUp := func() error {
		kill(entries)
		m.killAllNow()
		return ctx.Err()
	}
	for _, e := range entries {
		select {
		case <-e.ready:
		case <-ctx.Done():
			return giveUp()
		}
		if e.p != nil {
			e.p.retire(stopShutdown)
		}
	}
	for _, e := range entries {
		if e.p == nil {
			continue
		}
		select {
		case <-e.p.Done():
		case <-ctx.Done():
			return giveUp()
		}
	}
	if err := m.killOrphans(ctx); err != nil {
		return giveUp()
	}
	return nil
}

// killOrphans is the Reaper's killOrphans, logged.
func (m *Manager) killOrphans(ctx context.Context) error {
	n, err := m.cfg.Reaper.killOrphans(ctx)
	m.logKilled(n)
	return err
}

// killAllNow is the Reaper's killAllNow, logged.
func (m *Manager) killAllNow() { m.logKilled(m.cfg.Reaper.killAllNow()) }

// logKilled names no upstream: the Reaper is every Manager's, and the first to stop kills what any of
// their processes left.
func (m *Manager) logKilled(n int) {
	if n > 0 {
		m.cfg.Log.Info("killed upstream descendants outside their process group", "descendants", n)
	}
}

// Kill ends every process and its group at once (SIGKILL), without waiting for the exits: for a stop that
// cannot wait, such as a second stop signal (#710). Get fails afterwards, and a spawn under way, which
// may already have its process, is waited for, up to the spawn timeout, so it is killed too. It
// closes the Manager and waits for each start as Shutdown does, without the stop's grace periods.
// With a Reaper it then kills byward's children, the other Managers' processes too, for up to
// killNowFor (#1183): byward must be ending. A descendant that is not byward's by then is missed.
func (m *Manager) Kill() {
	m.mu.Lock()
	m.closed = true
	entries := m.entriesLocked()
	m.mu.Unlock()
	spawned := time.After(m.cfg.SpawnTimeout)
	for _, e := range entries {
		select {
		case <-e.ready:
		case <-spawned:
		}
	}
	kill(entries)
	m.killAllNow()
}

// kill kills the process of every entry that has started, and its group.
func kill(entries []*entry) {
	for _, e := range entries {
		select {
		case <-e.ready:
			if e.p != nil {
				e.p.kill()
			}
		default: // still starting: there is no process to kill yet
		}
	}
}

// openTokenSocket opens the token socket of a process started for id in dir; it answers for the
// identity latest gives at the time of each ask.
func (m *Manager) openTokenSocket(dir string, id Identity, latest func() Identity) (*tokensocket.Socket, error) {
	ask := m.cfg.DownstreamToken
	return tokensocket.Listen(dir, m.log.With("user_key", id.Subject), func(ctx context.Context) tokensocket.DownstreamToken { return ask(ctx, latest()) })
}

// forget drops e: from the keys if it is still there, and from the cap count.
func (m *Manager) forget(e *entry) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if k := (procKey{m, e.key}); m.pool.procs[k] == e { // as in evictLocked: the key may be another entry's now
		delete(m.pool.procs, k)
	}
	delete(m.pool.live, e)
}

// sessionDirPattern names a process's session directory, to which os.MkdirTemp appends a uint32
// in decimal: at longest longestSessionDirSuffix.
const (
	sessionDirPattern       = "byward-session-"
	longestSessionDirSuffix = "4294967295" // math.MaxUint32
)

// ErrTempDirTooLong is returned by New when, with On-Behalf-Of, the temporary directory leaves no
// room for a token socket path; its fix is TMPDIR.
var ErrTempDirTooLong = errors.New("temporary directory too long for the token socket")

// checkTempDirFitsTokenSocket fails when the token socket in a session directory under tempDir
// (os.TempDir() when empty) can be longer than a socket path may be, naming the limit.
func checkTempDirFitsTokenSocket(tempDir string) error {
	if tempDir == "" {
		tempDir = os.TempDir()
	}
	longest := filepath.Join(tempDir, sessionDirPattern+longestSessionDirSuffix, tokensocket.FileName)
	if len(longest) > tokensocket.MaxPath {
		return fmt.Errorf("%w: with On-Behalf-Of, each process's token socket is %s, up to %d bytes, longer than the %d bytes a socket path may have on %s; set a shorter temporary directory (TMPDIR)",
			ErrTempDirTooLong, filepath.Join(tempDir, sessionDirPattern+"<n>", tokensocket.FileName), len(longest), tokensocket.MaxPath, runtime.GOOS)
	}
	return nil
}

// makeSessionDir makes a process's session directory, or returns "" when nothing uses one: not the
// command or its environment, no token socket, and no isolation, under which it is the only writable
// place.
func (m *Manager) makeSessionDir() (string, error) {
	if !m.cmd.usesSessionDir() && m.cfg.DownstreamToken == nil && m.cfg.Isolation == nil {
		return "", nil
	}
	return os.MkdirTemp(m.cfg.TempDir, sessionDirPattern)
}

// CheckSessionDir makes a session directory as each process start does, and removes it: an error
// means that no process can start, or that its directory would stay behind. It starts none.
func (m *Manager) CheckSessionDir() error {
	dir, err := m.makeSessionDir()
	if err != nil || dir == "" {
		return err
	}
	return os.Remove(dir)
}

// spawn starts one upstream process. The session directory, if the command or the token socket
// uses one, is created first and removed on every failure path; latest is the identity the token
// socket answers for.
func (m *Manager) spawn(ctx context.Context, id Identity, onExit func(), latest func() Identity) (_ *Process, err error) {
	ctx, cancel := context.WithTimeout(ctx, m.cfg.SpawnTimeout)
	defer cancel()

	iso := m.cfg.Isolation
	dir, err := m.makeSessionDir()
	if err != nil {
		return nil, fmt.Errorf("stdio: session directory: %w", err)
	}
	var sock *tokensocket.Socket
	var files []*os.File // every pipe end, closed on failure
	defer func() {
		if err != nil {
			for _, f := range files {
				_ = f.Close()
			}
			if sock != nil {
				sock.Close()
			}
			if dir != "" {
				_ = os.RemoveAll(dir)
			}
		}
	}()
	var fixed map[string]string
	if iso != nil {
		if fixed, err = isolatedEnv(dir); err != nil {
			return nil, err
		}
	}
	env := m.cmd.environ(m.cfg.LookupEnv, id, dir, fixed)
	if m.cfg.DownstreamToken != nil {
		if sock, err = m.openTokenSocket(dir, id, latest); err != nil {
			return nil, err
		}
		env = append(env, tokensocket.EnvDownstreamTokenSocket+"="+sock.Path)
	}
	pipe := func() (r, w *os.File, err error) {
		r, w, err = os.Pipe()
		if err == nil {
			files = append(files, r, w)
		}
		return r, w, err
	}
	inR, inW, err := pipe()
	if err != nil {
		return nil, fmt.Errorf("stdio: pipe: %w", err)
	}
	outR, outW, err := pipe()
	if err != nil {
		return nil, fmt.Errorf("stdio: pipe: %w", err)
	}
	errR, errW, err := pipe()
	if err != nil {
		return nil, fmt.Errorf("stdio: pipe: %w", err)
	}
	var repR, repW *os.File // the launcher's report, with isolation
	if iso != nil {
		if repR, repW, err = pipe(); err != nil {
			return nil, fmt.Errorf("stdio: pipe: %w", err)
		}
	}
	if err = ctx.Err(); err != nil {
		return nil, fmt.Errorf("stdio: spawn: %w", err)
	}

	cmd := &exec.Cmd{
		Path:        m.cmd.path,
		Args:        m.cmd.argv(dir),
		Env:         env,
		Stdin:       inR,
		Stdout:      outW,
		Stderr:      errW,
		SysProcAttr: &syscall.SysProcAttr{Setpgid: true},
	}
	var rules []isolation.Rule
	if iso != nil {
		rules = iso.rules(dir)
		launcher := iso.launcher()
		cmd.Path, cmd.Args = launcher, append([]string{launcher}, isolation.Args(3, iso.AllowFileMetadata, rules, m.cmd.path, cmd.Args)...)
		cmd.ExtraFiles = []*os.File{repW} // descriptor 3; the launcher closes it on exec
	}
	if err = m.cfg.Reaper.start(cmd, m.start); err != nil {
		return nil, fmt.Errorf("stdio: start %s: %w", m.cmd.name, m.cmd.startError(err))
	}
	_ = inR.Close()
	_ = outW.Close()
	_ = errW.Close()
	if iso != nil {
		_ = repW.Close()
		err = m.launched(ctx, repR, rules)
		_ = repR.Close()
	}
	if err == nil {
		err = ctx.Err() // the start itself overran the spawn timeout
		if err != nil {
			err = fmt.Errorf("stdio: spawn timeout: %w", err)
		}
	}
	if err != nil {
		signalProcess(cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
		m.cfg.Reaper.forget(cmd)
		return nil, err
	}

	opts := processOptions{
		log: m.log.With("process", cmd.Process.Pid, "user_key", id.Subject), clock: m.cfg.Clock,
		idleFor: m.cfg.IdleTimeout, grace: m.cfg.KillGrace, maxMsg: m.cfg.MaxMessageBytes, backlog: m.pool.backlog, user: id.user(),
	}
	opts.reaped = func() { m.cfg.Reaper.forget(cmd) }
	if sock != nil {
		// Closed as soon as the process is reaped: a descendant that still holds its pipes must not
		// keep a socket whose root's PID may already be reused.
		opts.reaped = func() { sock.Close(); m.cfg.Reaper.forget(cmd) }
		go sock.Serve(cmd.Process) // only cmd.Wait reaps it: the Reaper leaves registered processes alone
	}
	return startProcess(cmd, inW, outR, errR, dir, opts, onExit), nil
}
