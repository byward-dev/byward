package token

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Box seals arbitrary bytes for one purpose with the key ring: the broker's login-in-progress
// cookie (ADR-0007 §3) and the IdP tokens kept in the store (ADR-0006 §1). The purpose and the
// expiry are associated data, so a box sealed for one purpose never opens for another, and an
// expired box does not open at all.
//
// Each purpose has its own key, derived from the ring key (ADR-0006 §8, keyring.go), which seals and
// opens its boxes; the ring key itself seals nothing.
type Box struct {
	ring    *KeyRing
	purpose Purpose
	now     func() time.Time
}

const boxLabel = "byward box\x00"

// boxVersion is a box's layout: its header byte and part of its associated data. It is the box's
// own and moves only when the box layout changes, never with the proxy tokens' formatVersion:
// every grant's IdP tokens, consents, sign-ins in flight and MCP session IDs are stored in boxes,
// and a bump would make them all unreadable. 2 is the byte of every box sealed since v0.2.0 (v0.1.x
// sealed 1, and those boxes stopped opening at the v0.2 upgrade).
const boxVersion = 2

// ErrBoxExpired is Open's error for a box that is genuine but past its expiry: it is checked only
// after the box opened, so a tampered or foreign box is never reported as expired. Seal returns it
// for an expiry that has already passed.
var ErrBoxExpired = errors.New("token: box expired")

// NewBox binds ring to purpose, one of the Box purposes (boxPurposes).
func NewBox(ring *KeyRing, purpose Purpose, now func() time.Time) (*Box, error) {
	if ring == nil {
		return nil, errors.New("token: a box needs a key ring")
	}
	if !isBoxPurpose(purpose) {
		return nil, fmt.Errorf("token: %q is not a box purpose", purpose)
	}
	if now == nil {
		now = time.Now
	}
	return &Box{ring: ring, purpose: purpose, now: now}, nil
}

// Seal returns plain sealed until expiresAt, base64url-encoded.
func (b *Box) Seal(plain []byte, expiresAt time.Time) (string, error) {
	exp := expiresAt.Unix()
	if exp <= b.now().Unix() {
		return "", ErrBoxExpired
	}
	k := b.ring.signing
	header := append([]byte{boxVersion, byte(len(k.id))}, k.id...) //nolint:gosec // G115: key IDs are at most 64 bytes
	header = binary.BigEndian.AppendUint64(header, uint64(exp))    //nolint:gosec // G115: checked positive above
	sealed := k.seal(b.purpose, header, plain, b.ad(k.id, exp))
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

// Open returns the plain bytes of a box that is unexpired, sealed for this purpose, with a key in
// the ring. Every failure looks the same to the caller's client; the error tells expiry
// (ErrBoxExpired) apart for audit.
func (b *Box) Open(s string) ([]byte, error) {
	plain, _, err := b.OpenUntil(s)
	return plain, err
}

// OpenUntil opens s as Open does, and also returns when the box expires: from that moment on it no longer opens.
func (b *Box) OpenUntil(s string) ([]byte, time.Time, error) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || len(raw) < 2 || raw[0] != boxVersion {
		return nil, time.Time{}, errOpen
	}
	n := int(raw[1])
	if n == 0 || len(raw) < 2+n+8 {
		return nil, time.Time{}, errOpen
	}
	kid := string(raw[2 : 2+n])
	exp := int64(binary.BigEndian.Uint64(raw[2+n : 2+n+8])) //nolint:gosec // G115: sealed as associated data
	k, err := b.ring.lookup(kid)
	if err != nil {
		return nil, time.Time{}, errOpen
	}
	plain, err := k.open(b.purpose, raw[2+n+8:], b.ad(kid, exp))
	if err != nil {
		return nil, time.Time{}, errOpen
	}
	if exp <= b.now().Unix() {
		return nil, time.Time{}, ErrBoxExpired
	}
	return plain, time.Unix(exp, 0), nil
}

// SealJSON seals the JSON encoding of v until expiresAt.
func (b *Box) SealJSON(v any, expiresAt time.Time) (string, error) {
	plain, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return b.Seal(plain, expiresAt)
}

// OpenJSON opens s as Open does and decodes its JSON into v. The caller checks what v must hold.
func (b *Box) OpenJSON(s string, v any) error {
	plain, err := b.Open(s)
	if err != nil {
		return err
	}
	return json.Unmarshal(plain, v)
}

func (b *Box) ad(kid string, exp int64) []byte {
	a := []byte(boxLabel)
	a = append(a, boxVersion)
	a = binary.BigEndian.AppendUint16(a, uint16(len(kid))) //nolint:gosec // G115: at most 64
	a = append(a, kid...)
	a = binary.BigEndian.AppendUint64(a, uint64(exp))            //nolint:gosec // G115: positive
	a = binary.BigEndian.AppendUint16(a, uint16(len(b.purpose))) //nolint:gosec // G115: a short constant (boxPurposes)
	return append(a, b.purpose...)
}
