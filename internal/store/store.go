// Package store is the broker's persistent state, and the gateway's events (ADR-0007; ADR-0036 §10):
// one narrow interface split by
// concern, with a conformance suite (storetest) every adapter must pass. Adapters live in
// internal/store/<impl>; only internal/server picks one.
package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"time"
)

// Errors every adapter returns for these cases.
var (
	ErrNotFound = errors.New("store: not found")
	// ErrConsumed: an authorization code was already used. ADR-0006 §5: the caller revokes the
	// code's grant.
	ErrConsumed = errors.New("store: already consumed")
	// ErrExists: a grant ID, a grant's code or a refresh-token hash is already stored.
	ErrExists = errors.New("store: already exists")
	// ErrInvalid: an argument the contract refuses: a grant, client or consent missing a field or a
	// lifetime (CheckNew), a spend expiring by now (CheckSpend), a RedeemGrant expiry not after the
	// grant's creation, empty IdP tokens for SetIdPTokens, a rotation whose next token is for another
	// grant, or a subject cut-off without a subject. An empty subject in a Revocation must never reach
	// the deny list.
	ErrInvalid = errors.New("store: invalid argument")
	// ErrRevoked: CreateGrant for a subject whose retained cut-off covers the grant (a login that
	// was in flight when revoke-user ran).
	ErrRevoked = errors.New("store: subject revoked")
	// ErrReused: a rotated refresh token was presented again outside the grace window, or was not
	// the immediate predecessor of the current one. The store has already revoked the grant
	// (ADR-0006 §4).
	ErrReused = errors.New("store: refresh token reused")
	// ErrFull: CreateClient found the cap of live client registrations reached, and too few of them
	// never used to make room (ADR-0008 §3).
	ErrFull = errors.New("store: client registrations full")
	// ErrNoStore: an Open that must find an existing store (an operator command's) found none at the
	// configured place, or one without byward's schema, and created, migrated and wrote nothing.
	ErrNoStore = errors.New("no byward store there")
	// ErrOlderSchema and ErrNewerSchema: an Open that must not migrate (an operator command's) found
	// the store at another binary's schema version, and changed nothing.
	ErrOlderSchema = errors.New("the store's schema is older than this byward's")
	ErrNewerSchema = errors.New("the store's schema is newer than this byward's")
)

// UnusedClientLifetime is how long a dynamically registered client that never redeemed a code is
// kept (ADR-0008 §3): Collect deletes it after this, whatever its ExpiresAt.
const UnusedClientLifetime = 24 * time.Hour

// How long Collect keeps a revocation (ADR-0006 §3, §5): until every token it covers has expired or is
// refused for its age.
//
// Adapters may keep times at microsecond precision (PostgreSQL timestamptz); callers must not
// rely on finer differences.
const (
	// GrantRevocationRetention is a grant's: only byward's own access tokens carry a grant. It must
	// exceed their longest lifetime plus the clock leeway the validator allows on `exp` (30 s): an
	// hour and a minute leaves 30 s beside ClockMargin.
	GrantRevocationRetention = time.Hour + time.Minute + ClockMargin

	// AppTokenMaxAge is how long after its issue an app-only token is still accepted, whatever its
	// exp (apptoken): the IdP sets that token's lifetime, and Microsoft states no maximum for an
	// app-only one, so this is what bounds the tokens a cut-off covers. It leaves an hour above the
	// 28 h Microsoft gives for its longest-lived access tokens of any kind (ADR-0022, #1295).
	AppTokenMaxAge = 29 * time.Hour

	// CutOffRetention is a subject's or every subject's (revoke-user, revoke-all), which cover app-only
	// tokens as well as byward's own.
	CutOffRetention = AppTokenMaxAge + time.Minute + ClockMargin
)

// Clocks of several hosts (#1317).
const (
	// ClockMargin is how much longer than needed Collect keeps what stops a replay or carries a
	// revocation: a replica whose clock is behind by less than this still finds the record for as long as it
	// accepts what the record refuses.
	ClockMargin = 5 * time.Minute

	// ClockLimit is the difference between a host's clock and the database's above which byward
	// warns: half of the leeway token checks allow between two clocks (token.Leeway, idp.Leeway), so two
	// replicas within it of the database are within the leeway of each other.
	ClockLimit = 15 * time.Second
)

// Store is everything the broker keeps, and the gateway's events (ADR-0036 §10).
//
// Values passed in and returned are copies: changing a slice after a call never changes what is
// stored. Codes and refresh tokens belong to a grant that must exist (ErrNotFound otherwise) and go
// when it goes. A call under an ended context fails with an error errors.Is matches to the
// context's, context.Canceled for a request that ended, and changes nothing (storetest's
// CallsUnderAnEndedContextFailAndChangeNothing holds every implementation to it).
type Store interface {
	Grants
	Codes
	Logins
	ClientAssertions
	ConsentAnswers
	RefreshTokens
	Revocations
	Clients
	Consents
	Events
	Collector
}

// Collector removes expired rows (ADR-0007 §1).
type Collector interface {
	// Collect deletes codes (pending or consumed) with ExpiresAt <= now, refresh tokens with
	// IdleExpiresAt <= now, grants with ExpiresAt <= now together with their codes and refresh tokens,
	// grant revocations with At <= now - GrantRevocationRetention, cut-offs with At <= now -
	// CutOffRetention, clients with ExpiresAt <= now or never used and CreatedAt <= now -
	// UnusedClientLifetime, consents with ExpiresAt <= now, spent logins, spent client assertions and
	// consent answers with expiresAt <= now - ClockMargin, events with At <= now - EventRetention, and, in a store
	// with a Relay, its rounds with Expires <= now. An expired spent login, assertion or answer
	// already counts as absent, so the shared suite cannot see it collected: each adapter tests that
	// with its own row count. A store shared by several replicas may return nil having deleted nothing
	// while another replica collects; the rows go at a later call. A store with a clock of its own takes the
	// earlier of now and that clock.
	Collect(ctx context.Context, now time.Time) error
}

// Grant is one user's authorization of one MCP client (CONTEXT.md "Grant").
type Grant struct {
	ID       string
	ClientID string
	Subject  string // the IdP user key (`tid:oid` for Entra)
	Issuer   string // the IdP issuer
	Resource string
	Scopes   []string
	// IdPTokens are the IdP tokens, already encrypted by the caller (ADR-0006 §1, §8); the store
	// never sees them in clear. Nil when there are none.
	IdPTokens []byte
	CreatedAt time.Time
	ExpiresAt time.Time // absolute lifetime (ADR-0006 §5)
	Epoch     int64     // ADR-0007 §9; set by the store on create
	// Redeemed is set by RedeemGrant, when the grant's authorization code is redeemed; CreateGrant
	// stores every grant unredeemed. The cap on a user's grants counts the two apart (#1179), so
	// sign-ins nobody redeems never end a grant in use.
	Redeemed bool
}

// Clone is g sharing no slice with the caller, as the stores pass and return grants.
func (g Grant) Clone() Grant {
	g.Scopes = slices.Clone(g.Scopes)
	g.IdPTokens = slices.Clone(g.IdPTokens)
	return g
}

// CheckNew is CreateGrant's ErrInvalid rule for a grant about to be stored, which every adapter
// applies: an empty ID, ClientID or Subject, or an ExpiresAt not after CreatedAt.
func (g Grant) CheckNew() error {
	if g.ID == "" || g.ClientID == "" || g.Subject == "" || !g.ExpiresAt.After(g.CreatedAt) {
		return ErrInvalid
	}
	return nil
}

// Grants stores grants.
type Grants interface {
	// CreateGrant stores g and returns it with Epoch set. An existing ID is ErrExists; an empty ID,
	// ClientID or Subject, or an ExpiresAt not after CreatedAt, is ErrInvalid; a retained subject
	// cut-off, for g's subject or for all subjects, with Before after g.CreatedAt is ErrRevoked. The
	// cut-off check and the insert are one atomic step, so a grant never outlives a RevokeSubject or
	// RevokeAll that should have covered it.
	//
	// SQL adapters must serialize CreateGrant with RevokeSubject per subject, and with RevokeAll for
	// every subject: under READ COMMITTED each can miss the other's uncommitted row and both commit
	// (write skew). PostgreSQL: CreateGrant and RevokeSubject take pg_advisory_xact_lock(
	// hashtext(subject)) and pg_advisory_xact_lock_shared(<revoke-all key>), RevokeAll takes
	// pg_advisory_xact_lock(<revoke-all key>); or run all three SERIALIZABLE and retry on 40001.
	// SQLite: one writer, and all three start with BEGIN IMMEDIATE.
	//
	// g is stored unredeemed, whatever g.Redeemed says. With max > 0 and g holding IdP tokens (a
	// sign-in's grant), it caps g's subject at max live unredeemed grants that hold IdP tokens
	// (ExpiresAt after g.CreatedAt, IdPTokens not empty, not Redeemed), g included: in the same
	// atomic step, while the subject holds max or more, it ends the oldest (by CreatedAt, then ID)
	// as RevokeGrant would, as of g.CreatedAt, except that the user's consents stay: an eviction is
	// not a security event, and the consent is often the one just given for g's sign-in. A redeemed
	// grant is neither counted nor ended (RedeemGrant caps those), so sign-ins nobody redeems, which
	// a third-party page can force (#1179), never end a grant in use. A grant without IdP tokens (an
	// ID-JAG's) is neither counted nor ended, nor is one capped. It returns the IDs of the grants it
	// ended, oldest first, and never refuses g for the cap. max <= 0 is no cap. Concurrent calls for
	// one subject never leave more than max live.
	CreateGrant(ctx context.Context, g Grant, max int) (Grant, []string, error)
	// Grant returns the grant, or ErrNotFound. It does not check ExpiresAt.
	Grant(ctx context.Context, id string) (Grant, error)
	// RevokeGrant deletes the grant with its code and refresh tokens, and records
	// Revocation{GrantID: id, Before: at, At: at}; see Revocation.At for a store with a clock of its own. An unknown grant is ErrNotFound and records
	// nothing.
	RevokeGrant(ctx context.Context, id string, at time.Time) error
	// RedeemGrant marks a grant Redeemed and sets its ExpiresAt, when its authorization code is
	// redeemed. An unknown grant is ErrNotFound; an ExpiresAt not after CreatedAt is ErrInvalid. With
	// max > 0 and the grant holding IdP tokens, it caps the grant's subject at max live redeemed
	// grants that hold IdP tokens (ExpiresAt after at), the grant included: in the same atomic step,
	// while the subject holds max or more others, it ends the oldest of them (by CreatedAt, then ID)
	// as CreateGrant does, as of at. It returns the IDs of the grants it ended, oldest first, and
	// never refuses the redemption for the cap. max <= 0 is no cap. Concurrent calls for one subject
	// never leave more than max live.
	RedeemGrant(ctx context.Context, id string, at, expiresAt time.Time, max int) ([]string, error)
	// SetIdPTokens replaces a grant's sealed IdP tokens, held, with sealed, for a refresh that renewed
	// them at the IdP but failed afterwards or whose request ended (the IdP may have revoked the old
	// refresh token). It is one atomic step: an unknown or revoked grant, or one that no longer holds
	// held, usually because another replica's refresh replaced them, is ErrNotFound and nothing is written, so it
	// never restores a deleted grant or older tokens. Empty tokens, either, are ErrInvalid.
	SetIdPTokens(ctx context.Context, id string, held, sealed []byte) error
	// RevokeSubject is revoke-user (ADR-0006 §9): it records Revocation{Subject: subject, Before:
	// before, At: at} and deletes the subject's grants created before `before`, with their codes,
	// refresh tokens and IdP tokens; grants is how many. It records the cut-off even when the subject has
	// no grants. An empty subject is ErrInvalid.
	RevokeSubject(ctx context.Context, subject string, before, at time.Time) (grants int, err error)
	// RevokeAll is revoke-all (ADR-0006 §9, incident response): it records Revocation{All: true,
	// Before: before, At: at} and deletes every grant created before `before`, with their codes,
	// refresh tokens and IdP tokens, in one atomic step.
	RevokeAll(ctx context.Context, before, at time.Time) error
}

// PendingCode is what an authorization code stands for until /token redeems it. The code given to
// the client is sealed (internal/token, type Code) and carries the grant ID; this record holds the
// rest and makes the code single-use.
type PendingCode struct {
	GrantID       string
	ClientID      string
	RedirectURI   string
	CodeChallenge string // S256
	Scopes        []string
	ExpiresAt     time.Time
}

// Codes stores pending authorization codes.
type Codes interface {
	// PutCode stores the grant's code. A grant has at most one code, pending or consumed:
	// another is ErrExists. An unknown grant is ErrNotFound.
	PutCode(ctx context.Context, c PendingCode) error
	// ConsumeCode returns the code exactly once (an atomic conditional update). A consumed code is
	// kept until it expires, so a second call returns ErrConsumed; an unknown code, or one with
	// ExpiresAt <= now, is ErrNotFound.
	ConsumeCode(ctx context.Context, grantID string, now time.Time) (PendingCode, error)
}

// Logins records the logins in progress a callback has used (#150). The login itself lives only in
// a sealed cookie (ADR-0007 §3); this makes it single use on the server too, whatever the browser
// keeps. Only a hash of the login's IdP state is stored.
type Logins interface {
	// SpendLogin records the login with this hash as spent until expiresAt, in one atomic step: the
	// first call is nil, a later one before expiresAt ErrConsumed. A record past its expiry counts
	// as absent. A store with a clock of its own gives each such record, assertions and answers
	// included, at least the time from now to expiresAt by that clock. An expiresAt not after now is ErrInvalid.
	SpendLogin(ctx context.Context, hash [sha256.Size]byte, now, expiresAt time.Time) error
}

// ClientAssertions records the assertions /token has accepted, so each is single use across every
// replica: private_key_jwt client assertions (ADR-0008 §6, #227) and ID-JAGs (ADR-0034 §7), in key
// spaces that never meet. Only a hash of its replay key is stored, never the jti itself.
type ClientAssertions interface {
	// SpendAssertion records the assertion with this hash as spent until expiresAt, in one atomic
	// step: the first call is nil, a later one before expiresAt ErrConsumed. A record past its expiry
	// counts as absent, as SpendLogin says. An expiresAt not after now is ErrInvalid.
	SpendAssertion(ctx context.Context, hash [sha256.Size]byte, now, expiresAt time.Time) error
}

// ConsentAnswers records the answer to each consent page (a flow), so a flow is answered once across
// every replica: the first answer wins, and the same answer again repeats it (#903). Rows last as
// long as the flow and ClockMargin, which bounds them.
type ConsentAnswers interface {
	// PriorAnswer returns the answer recorded for the flow with this hash: ok is false when none is,
	// or the record has expired by now. It is a fast path only, read before a check that may turn
	// the answer away unrecorded; AnswerFlow decides.
	PriorAnswer(ctx context.Context, hash [sha256.Size]byte, now time.Time) (allow, ok bool, err error)
	// AnswerFlow records allow as the answer to the flow with this hash until expiresAt, unless an
	// answer is already recorded, in one atomic step. It returns the recorded answer, which is allow
	// when this call recorded it (first). A record past its expiry counts as absent, as SpendLogin says. An expiresAt
	// not after now is ErrInvalid.
	AnswerFlow(ctx context.Context, hash [sha256.Size]byte, allow bool, now, expiresAt time.Time) (answer, first bool, err error)
}

// CheckSpend is the ErrInvalid rule of SpendLogin, SpendAssertion and AnswerFlow: an expiresAt not
// after now.
func CheckSpend(now, expiresAt time.Time) error {
	if !expiresAt.After(now) {
		return ErrInvalid
	}
	return nil
}

// RefreshToken is a stored refresh token: only its hash (ADR-0006 §4).
type RefreshToken struct {
	Hash          [sha256.Size]byte
	GrantID       string
	ClientID      string
	CreatedAt     time.Time
	IdleExpiresAt time.Time // 14 days idle by default (ADR-0006 §5)
	// RotatedAt is when the token was rotated away; zero while it is the grant's current token.
	// The store sets it; it is ignored on Put.
	RotatedAt time.Time
}

// RotateRequest rotates one refresh token (ADR-0006 §4).
type RotateRequest struct {
	Old  [sha256.Size]byte // the presented token's hash
	Next RefreshToken      // the replacement, for the same grant
	// IdPTokens, when not nil, replace the grant's IdP tokens in the same transaction: the IdP may
	// have rotated its own refresh token during this refresh.
	IdPTokens []byte
	Now       time.Time
	Grace     time.Duration // reuse of the immediate predecessor within Grace is allowed (WithinGrace)
}

// WithinGrace reports whether a refresh token rotated at rotatedAt may be presented again at now: less
// than grace after its rotation. A now before the rotation is within any grace: the request may have
// arrived first, or the clocks may disagree (another replica's, or one stepped back). With no grace,
// every reuse is refused whatever the clocks say.
func WithinGrace(rotatedAt, now time.Time, grace time.Duration) bool {
	return grace > 0 && now.Sub(rotatedAt) < grace
}

// RefreshTokens stores refresh tokens, rotated on every use.
type RefreshTokens interface {
	// PutRefreshToken stores t. An existing hash is ErrExists; an unknown grant ErrNotFound.
	PutRefreshToken(ctx context.Context, t RefreshToken) error
	// RefreshToken returns the token with this hash; an unknown one, one with
	// IdleExpiresAt <= now, or one whose grant's Epoch is older than the store's current epoch
	// (the store was restored since, ADR-0007 §9) is ErrNotFound.
	RefreshToken(ctx context.Context, hash [sha256.Size]byte, now time.Time) (RefreshToken, error)
	// RotateRefreshToken is one atomic step. If Old is current, it is marked rotated and Next
	// becomes current. If Old was rotated WithinGrace and its successor is still current
	// (a retried refresh whose response was lost), that successor is rotated to Next instead. Any
	// other reuse revokes Old's grant as RevokeGrant does, with Now as its at, and returns
	// ErrReused. Old unknown, idle-expired or from an older epoch is ErrNotFound; Next for another
	// grant is ErrInvalid; an existing Next hash is ErrExists.
	RotateRefreshToken(ctx context.Context, r RotateRequest) error
}

// Revocation is one entry of the deny list (ADR-0006 §3): a revoked grant, every grant of a subject
// issued before a time, or every grant of every subject issued before a time. Exactly one of
// GrantID, Subject and All says which; a revocation naming none of them revokes nothing, so a zero
// value can never revoke everyone by mistake.
type Revocation struct {
	GrantID string // a single grant
	Subject string // a subject cut-off (revoke-user)
	All     bool   // a cut-off for every subject (revoke-all); set only by Grants.RevokeAll
	Before  time.Time
	// At is when it was made, from which its retention counts: by the clock of the host that made it or, in a
	// store with a clock of its own, by that one when it is later (#1317).
	At time.Time
}

// Revocations feeds the in-memory deny list. Revocations are written by Grants.RevokeGrant,
// Grants.RevokeSubject, Grants.RevokeAll and a reuse in RefreshTokens.RotateRefreshToken, in the
// same transaction that deletes the grants they cover.
type Revocations interface {
	// Revocations returns every retained revocation, oldest At first (ties in any order). The deny
	// list is rebuilt from it on each sync: a cursor would miss rows that commit out of At order
	// on another replica. Retention keeps the set small.
	Revocations(ctx context.Context) ([]Revocation, error)
}

// Client is a dynamically registered MCP client (ADR-0008 §2-3). Metadata is the registered client
// metadata as the registration package encodes it; the store does not interpret it.
type Client struct {
	ID        string
	Metadata  []byte
	CreatedAt time.Time
	UsedAt    time.Time // zero until the client first redeems a code
	ExpiresAt time.Time
}

// CheckNew is CreateClient's ErrInvalid rule for a client about to be registered: an empty ID or
// Metadata, a non-zero UsedAt, or an ExpiresAt not after CreatedAt.
func (c Client) CheckNew() error {
	if c.ID == "" || len(c.Metadata) == 0 || !c.UsedAt.IsZero() || !c.ExpiresAt.After(c.CreatedAt) {
		return ErrInvalid
	}
	return nil
}

// Clients are dynamic client registrations, with a sliding expiry (ADR-0008 §3).
type Clients interface {
	// CreateClient stores c. An existing ID is ErrExists; an empty ID or Metadata, a non-zero
	// UsedAt, or an ExpiresAt not after CreatedAt is ErrInvalid. With max > 0 it caps the live clients
	// (ExpiresAt after c.CreatedAt) at max, c included: while max or more are stored, it deletes the
	// never used (UsedAt zero) that expires first (by ExpiresAt, then ID), so registrations nobody uses
	// never keep a new client out (#1302). That is the oldest one, as every registration gets the same
	// lifetime and only a use extends it; the expiry is what the stores index. A client marked used (UseClient) is never
	// deleted for this: when too few unused ones are left to make room, it is ErrFull and nothing
	// changes. The count, the deletion and the insert are one atomic step, so concurrent registrations
	// never exceed max, nor delete a client a UseClient has marked used. max <= 0 is no cap.
	// It returns the IDs of the clients it deleted, in no particular order: nil when none, and with any
	// error.
	CreateClient(ctx context.Context, c Client, max int) (evicted []string, err error)
	// Client returns the client, or ErrNotFound. It does not check ExpiresAt.
	Client(ctx context.Context, id string) (Client, error)
	// UseClient records a use at now: it sets UsedAt to now if it is zero, and extends ExpiresAt to
	// expires if that is at least minExtension later than the stored one, so a busy client does not
	// write on every use. An unknown client is ErrNotFound. It never shortens ExpiresAt.
	UseClient(ctx context.Context, id string, now, expires time.Time, minExtension time.Duration) error
}

// ConsentKey says what a remembered consent covers (ADR-0010 §3): one user of one IdP, one client,
// one redirect key and one resource. The redirect key is the redirect URI as the caller compares
// it; for loopback the caller drops the port (ADR-0009 §2).
type ConsentKey struct {
	Issuer   string
	Subject  string
	ClientID string
	Redirect string
	Resource string
}

// Consent is a user's remembered Allow: the scopes approved, and until when it counts.
type Consent struct {
	Key        ConsentKey
	Scopes     []string
	ApprovedAt time.Time
	ExpiresAt  time.Time
	// RecordsLifetime marks a consent written under the rule that Scopes holds offline_access
	// exactly when the page said "up to 30 days" (#287, #363). A consent without it is from before
	// that rule, or was rewritten by a replica on an older binary during a rolling upgrade, and its
	// offline_access does not count.
	RecordsLifetime bool
	// Lifetime is how long the consent page said the access may last when the user allowed it: the
	// grant's lifetime, or one access token's (#727). Zero when written stores none. A consent whose
	// last write recorded none (one from before #727, or rewritten by a replica on an older binary)
	// reads as UnrecordedLifetime. The SQL stores keep whole microseconds; the broker writes whole
	// minutes.
	Lifetime time.Duration
}

// UnrecordedLifetime is the lifetime a consent reads as when its last write recorded none (#727).
// Before v0.5.0 (#722) the grant's lifetime was fixed at 30 days and an access token's at 1 hour, so
// no page showed longer; v0.5.0 under the default setting showed the same. A consent v0.5.0 wrote
// under a lowered lifetime reads longer than its page showed: a known gap in the security posture.
const UnrecordedLifetime = 30 * 24 * time.Hour

// LifetimeRead is the Lifetime a consent reads as, given the one its last write recorded (0 for
// none).
func LifetimeRead(recorded time.Duration) time.Duration {
	if recorded == 0 {
		return UnrecordedLifetime
	}
	return recorded
}

// CheckNew is RememberConsent's ErrInvalid rule for a consent about to be remembered: an empty key
// field, no scopes, or an ExpiresAt not after ApprovedAt.
func (c Consent) CheckNew() error {
	k := c.Key
	if k.Issuer == "" || k.Subject == "" || k.ClientID == "" || k.Redirect == "" || k.Resource == "" || len(c.Scopes) == 0 || !c.ExpiresAt.After(c.ApprovedAt) {
		return ErrInvalid
	}
	return nil
}

// Consents is the remembered-consent registry (ADR-0010 §2-3). Revoking forgets, in the same
// transaction that deletes the grants: RevokeGrant and a refresh-token reuse forget the consents of
// the grant's user and client, RevokeSubject the subject's consents approved before its cut-off,
// RevokeAll every consent approved before its cut-off. A grant that merely expires forgets nothing.
// A store restored from an older copy forgets every consent: revocations made after the copy are
// lost with it (ADR-0007 §9).
type Consents interface {
	// RememberConsent stores c, replacing a consent with the same key (scopes and lifetime too).
	// An empty key field, no scopes, or ExpiresAt not after ApprovedAt is ErrInvalid.
	RememberConsent(ctx context.Context, c Consent) error
	// Consent returns the consent for k, or ErrNotFound. It does not check ExpiresAt.
	Consent(ctx context.Context, k ConsentKey) (Consent, error)
}
