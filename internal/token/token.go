// Package token mints and opens the broker's proxy tokens (ADR-0006, ADR-0014).
//
// Access tokens and authorization codes are sealed: AES-256-GCM with a random 96-bit nonce, the
// key chosen by the key ID in the token header, and the format version, token type, key ID and
// resource URL bound as associated data. They carry a grant ID, a subject, iat and exp; access
// tokens also carry the client ID and the identity claims the operator asserts to the upstream
// (ADR-0016 §1), so a request needs no store read (ADR-0014 §2).
// Refresh tokens are opaque random strings stored as a SHA-256 hash (ADR-0006 §4).
//
// Wire format of a sealed token:
//
//	prefix || base64url( version(1) || len(kid)(1) || kid || nonce(12) || ciphertext || tag(16) )
//
// Each token type has its own key, derived from the ring key (keyring.go). This release opens with
// it but still seals with the ring key itself (#938), so until the derived keys seal, one ring key
// must not seal more than 2^32 tokens and boxes together (the random-nonce collision bound of
// cipher.NewGCMWithRandomNonce); after, each derived key carries that bound. Rotating to a new ring
// key resets the count.
package token

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/byward-dev/byward/internal/resource"
)

// Type is a sealed token type. It selects the prefix and is part of the associated data, so a
// token of one type never opens as another.
type Type byte

// Sealed token types.
const (
	Access Type = 1
	Code   Type = 2
)

// Prefixes make tokens recognisable to secret scanners and reject foreign strings before any
// cryptography (ADR-0006 §8). The prefix is not a security boundary: the type is also sealed.
const (
	// Prefix starts every sealed token; the MCP endpoint dispatches on it (ADR-0022 §2).
	Prefix        = "byw_"
	AccessPrefix  = Prefix + "at_"
	CodePrefix    = "byw_ac_"
	RefreshPrefix = "byw_rt_"
)

func (t Type) prefix() string {
	switch t {
	case Access:
		return AccessPrefix
	case Code:
		return CodePrefix
	}
	return ""
}

// purpose is the sealing purpose of t: its key is the one derived for it.
func (t Type) purpose() Purpose {
	switch t {
	case Access:
		return PurposeAccessToken
	case Code:
		return PurposeCode
	}
	return ""
}

// formatVersion is the wire format. Version 2 added the client ID and the asserted identity
// claims; version 1 tokens are refused, so clients refresh once after an upgrade. A new format (for
// example with a `cnf` claim for DPoP) gets a new number.
const formatVersion = 2

// MaxLen bounds a token before it is decoded. It leaves room for an access token whose asserted
// claims include up to 200 group IDs (Entra's overage limit), about 11 KiB; with roles only a token
// stays under 1 KiB.
const MaxLen = 16 << 10

// maxResource bounds the resource URL bound into every token.
const maxResource = 8 << 10

const adLabel = "byward token\x00"

// Claims are what a sealed token carries.
type Claims struct {
	GrantID   string
	Subject   string
	IssuedAt  time.Time
	ExpiresAt time.Time
	// ClientID is required in access tokens; codes leave it, and the claims, empty.
	ClientID string
	// Claims are the identity claims asserted to the upstream.
	resource.Claims
}

// wireClaims is the sealed JSON; short names keep tokens small.
type wireClaims struct {
	GrantID   string `json:"gid"`
	Subject   string `json:"sub"`
	IssuedAt  int64  `json:"iat"`
	ExpiresAt int64  `json:"exp"`
	ClientID  string `json:"cid,omitempty"`
	wireAsserted
}

// wireAsserted is resource.Claims as a token seals them; embedded, its fields sit flat in the token's
// JSON. Same fields, types and order as resource.Claims, which it converts to and from.
type wireAsserted struct {
	Roles         []string `json:"rol,omitempty"`
	Groups        []string `json:"grp,omitempty"`
	Email         string   `json:"eml,omitempty"`
	EmailVerified bool     `json:"emv,omitempty"`
	Name          string   `json:"nam,omitempty"`
}

// ErrTooLong is returned by Seal when the claims do not fit in MaxLen.
var ErrTooLong = errTooLong

var (
	errMalformed = errors.New("token: malformed")
	errWrongType = errors.New("token: wrong token type")
	errVersion   = errors.New("token: unknown format version")
	errOpen      = errors.New("token: cannot open")
	errClaims    = errors.New("token: invalid claims")
	errTooLong   = errors.New("token: claims too large for a token")
)

// Sealer seals and opens tokens for one resource URL with one key ring.
type Sealer struct {
	ring     *KeyRing
	resource string
}

// NewSealer binds ring to resource, the proxy's public MCP URL. A token sealed for one resource
// never opens for another.
func NewSealer(ring *KeyRing, resource string) (*Sealer, error) {
	if ring == nil || resource == "" || len(resource) > maxResource {
		return nil, errors.New("token: a sealer needs a key ring and a resource URL of at most 8 KiB")
	}
	return &Sealer{ring: ring, resource: resource}, nil
}

// Seal returns a token of type t carrying c, sealed with the signing key.
func (s *Sealer) Seal(t Type, c Claims) (string, error) {
	if t.prefix() == "" {
		return "", errWrongType
	}
	// Tokens carry whole seconds; check what Open will see, not what was passed in.
	c.IssuedAt, c.ExpiresAt = c.IssuedAt.Truncate(time.Second), c.ExpiresAt.Truncate(time.Second)
	if err := c.validate(t); err != nil {
		return "", err
	}
	plain, err := json.Marshal(wireClaims{GrantID: c.GrantID, Subject: c.Subject, IssuedAt: c.IssuedAt.Unix(), ExpiresAt: c.ExpiresAt.Unix(),
		ClientID: c.ClientID, wireAsserted: wireAsserted(c.Claims)})
	if err != nil {
		return "", err
	}
	k := s.ring.signing
	header := append([]byte{formatVersion, byte(len(k.id))}, k.id...) //nolint:gosec // G115: key IDs are at most 64 bytes (keyIDPattern)
	sealed := k.seal(t.purpose(), header, plain, s.ad(t, k.id))
	tok := t.prefix() + base64.RawURLEncoding.EncodeToString(sealed)
	if len(tok) > MaxLen {
		return "", errTooLong
	}
	return tok, nil
}

// Open checks a token of type t: prefix, then the format version (it selects the layout and is
// also sealed as associated data), then the AEAD open with the key named in the header, then the
// claims. ADR-0014 lists the version after the open; reading it first is safe because a changed
// version fails the open anyway. Open does not check time; Validator does.
func (s *Sealer) Open(t Type, tok string) (Claims, error) {
	plain, err := s.openPlain(t, tok)
	if err != nil {
		return Claims{}, err
	}
	var w wireClaims // decoded strictly: one object, known fields only
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&w); err != nil || dec.More() {
		return Claims{}, errClaims
	}
	c := Claims{GrantID: w.GrantID, Subject: w.Subject, IssuedAt: time.Unix(w.IssuedAt, 0), ExpiresAt: time.Unix(w.ExpiresAt, 0),
		ClientID: w.ClientID, Claims: resource.Claims(w.wireAsserted)}
	if err := c.validate(t); err != nil {
		return Claims{}, err
	}
	return c, nil
}

// openPlain is Open up to the AEAD open: the sealed JSON of a token of type t, before decoding.
func (s *Sealer) openPlain(t Type, tok string) ([]byte, error) {
	p := t.prefix()
	if p == "" {
		return nil, errWrongType
	}
	if len(tok) > MaxLen {
		return nil, errMalformed
	}
	body, ok := strings.CutPrefix(tok, p)
	if !ok {
		return nil, errWrongType
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(body)
	if err != nil || len(raw) < 2 {
		return nil, errMalformed
	}
	// The version selects the layout, so it is read first; it is also sealed (associated data),
	// so a changed version fails the open below.
	if raw[0] != formatVersion {
		return nil, errVersion
	}
	n := int(raw[1])
	if n == 0 || len(raw) < 2+n {
		return nil, errMalformed
	}
	kid := string(raw[2 : 2+n])
	k, err := s.ring.lookup(kid)
	if err != nil {
		return nil, err
	}
	plain, err := k.open(t.purpose(), raw[2+n:], s.ad(t, kid))
	if err != nil {
		return nil, errOpen
	}
	return plain, nil
}

// ad is the associated data: everything that must not be swapped between tokens. Fields are
// length-prefixed so no two inputs share an encoding.
func (s *Sealer) ad(t Type, kid string) []byte {
	b := []byte(adLabel)
	b = append(b, formatVersion, byte(t))
	b = binary.BigEndian.AppendUint16(b, uint16(len(kid))) //nolint:gosec // G115: at most 64 (keyIDPattern)
	b = append(b, kid...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(s.resource))) //nolint:gosec // G115: at most maxResource (NewSealer)
	return append(b, s.resource...)
}

func (c Claims) validate(t Type) error {
	if c.GrantID == "" || c.Subject == "" || c.IssuedAt.Unix() <= 0 || !c.ExpiresAt.After(c.IssuedAt) {
		return errClaims
	}
	if t == Access && c.ClientID == "" { // RFC 9068 §2.2: the assertion needs it (ADR-0016 §1)
		return errClaims
	}
	return nil
}
