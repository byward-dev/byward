package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/byward-dev/byward/internal/assertion"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/resource"
)

// The identity assertion's JWKS documents (ADR-0016 §3): the ES256 keys at jwksPath, always, and the
// ML-DSA keys apart at jwksMLDSAPath, since an AKP key beside an EC key makes many verifiers refuse
// the whole set (#817).
const (
	jwksPath      = "/.well-known/jwks.json"
	jwksMLDSAPath = "/.well-known/jwks-ml-dsa.json"
)

// jwksDoc is one JWKS document the proxy serves, on both listeners.
type jwksDoc struct {
	path    string
	set     jose.JSONWebKeySet
	handler http.Handler
	// signing is set on the document holding the key that signs new assertions: jwks_uri names it.
	signing bool
	// algs are the algorithms of the document's keys, each once, in key order.
	algs []string
}

// jwksDocs are the documents k's keys are served in: the ES256 one always, the ML-DSA one while an
// ML-DSA key is loaded. Nil without keys (no HTTP upstream). Mounting, jwks_uri, `byward jwks` and
// doctor all read this list.
func jwksDocs(k *assertion.Keys) []jwksDoc {
	if k == nil {
		return nil
	}
	docs := []jwksDoc{newJWKSDoc(jwksPath, k.JWKS(), !k.SignsMLDSA())}
	if k.HasMLDSA() {
		docs = append(docs, newJWKSDoc(jwksMLDSAPath, k.MLDSAJWKS(), k.SignsMLDSA()))
	}
	return docs
}

func newJWKSDoc(path string, set jose.JSONWebKeySet, signing bool) jwksDoc {
	var algs []string
	for _, key := range set.Keys {
		if !slices.Contains(algs, key.Algorithm) {
			algs = append(algs, key.Algorithm)
		}
	}
	return jwksDoc{path: path, set: set, handler: assertion.JWKSHandler(set), signing: signing, algs: algs}
}

// mountJWKS serves each document at its path.
func mountJWKS(mux *http.ServeMux, docs []jwksDoc) {
	for _, d := range docs {
		mux.Handle("GET "+d.path, d.handler)
	}
}

// assertionJWKSURI is the public JWKS the discovery documents advertise, and the algorithms of its
// keys: the document holding the signing key, so it flips with a rotation between ES256 and ML-DSA;
// "" and nil without assertion keys.
func assertionJWKSURI(cfg *config.Config, parts *authParts) (string, []string) {
	for _, d := range jwksDocs(parts.assertionKeys) {
		if d.signing {
			return strings.TrimSuffix(cfg.Issuer(), "/") + d.path, d.algs
		}
	}
	return "", nil
}

// ErrNoMLDSAKey is ExportJWKS's answer for the ML-DSA set when no ML-DSA key is loaded.
var ErrNoMLDSAKey = errors.New("BYWARD_ASSERTION_KEYS_DIR holds no ML-DSA key, so there is no ML-DSA JWKS to export")

// ErrNoIdentityAssertionWithoutAuthentication is ExportJWKS's answer without authentication.
var ErrNoIdentityAssertionWithoutAuthentication = errors.New("with BYWARD_INSECURE_NO_AUTH no identity assertion is sent, so there are no assertion keys to export")

// ErrNoIdentityAssertionWithAStdioUpstream is ExportJWKS's answer with a stdio upstream.
var ErrNoIdentityAssertionWithAStdioUpstream = errors.New("with a stdio upstream (BYWARD_UPSTREAM_COMMAND) no identity assertion is sent, so there are no assertion keys to export; only an HTTP upstream gets one")

// ExportJWKS is `byward jwks`: the public keys of BYWARD_ASSERTION_KEYS_DIR as a JWKS, for an
// upstream that loads them from a file instead of fetching them (ADR-0016 §3): the document jwksDocs
// serves at jwksPath, or with mldsa the one at jwksMLDSAPath. Run it again after
// every key rotation. Without authentication, or with a stdio upstream, there is no identity
// assertion, so no keys to export: that is refused before any path is read, as revoke-user,
// revoke-all and store new-epoch refuse no authentication (L175, #429).
func ExportJWKS(cfg *config.Config, mldsa bool) ([]byte, error) {
	if cfg.NoAuth {
		return nil, ErrNoIdentityAssertionWithoutAuthentication
	}
	keys, err := assertionKeys(cfg)
	switch {
	case err != nil:
		return nil, err
	case keys == nil:
		return nil, ErrNoIdentityAssertionWithAStdioUpstream
	}
	path := jwksPath
	if mldsa {
		path = jwksMLDSAPath
	}
	for _, d := range jwksDocs(keys) {
		if d.path == path {
			return json.MarshalIndent(d.set, "", "  ")
		}
	}
	return nil, ErrNoMLDSAKey
}

// assertionKeys loads the identity assertion's signing keys from BYWARD_ASSERTION_KEYS_DIR. A stdio
// upstream gets no assertion (ADR-0016 §2, §6), so when every resource's upstream is stdio it reads
// nothing and returns nil keys and no error. loadAuthParts (the proxy, check and doctor) and `byward jwks` both decide here
// (#429).
func assertionKeys(cfg *config.Config) (*assertion.Keys, error) {
	if !anyUpstream(cfg, func(u *config.Upstream) bool { return u.Command == nil }) {
		return nil, nil
	}
	keys, err := assertion.LoadKeys(cfg.AssertionKeysDir, secretCheck(cfg))
	if err != nil {
		// No key generation (ADR-0007 §5, ADR-0016 §10): the operator creates the first key.
		return nil, fmt.Errorf("%s: %w (see docs/how-to/identity-assertion.md)", cfg.Values.NameAsGiven("assertion-keys-dir"), err)
	}
	return keys, nil
}

// assertionKeyWarnings warn, at every start, of an ML-DSA-87 signing key: its assertion makes the
// upstream's header about 6.7 KB, close to the 8 KiB header-line limit common in proxies and servers
// (#817). ML-DSA-65's is about 4.9 KB.
func assertionKeyWarnings(cfg *config.Config, k *assertion.Keys) []Warning {
	if k == nil || k.SigningAlgorithm() != jose.MLDSA87 {
		return nil
	}
	return []Warning{{Message: "the identity assertion is signed with ML-DSA-87, which makes its header about 6.7 KB, close to the 8 KiB header limits common in front of upstreams",
		Setting: cfg.Values.NameAsGiven("assertion-keys-dir"), Fix: "sign with an ML-DSA-65 key instead (docs/how-to/identity-assertion.md)"}}
}

// assertedClaims maps an upstream's BYWARD_ASSERTION_CLAIMS to the claims it opted into.
func assertedClaims(u *config.Upstream) resource.Asserted {
	var a resource.Asserted
	for _, c := range u.AssertionClaims {
		switch c {
		case "roles":
			a.Roles = true
		case "groups":
			a.Groups = true
		case "email":
			a.Email, a.UnverifiedEmail = true, u.AssertionUnverifiedEmail
		case "name":
			a.Name = true
		default: // config.AssertionClaimNames and this switch must list the same names
			panic("server: unhandled assertion claim " + c)
		}
	}
	return a
}

// resourceAsserted is the union of the claims r's upstreams opted into, which the broker seals into
// r's access tokens; each upstream's minter asserts only its own (ADR-0036 §15, invariant 22).
func resourceAsserted(r *config.Resource) resource.Asserted {
	var all resource.Asserted
	for _, u := range r.Upstreams() {
		a := assertedClaims(u)
		all.Roles, all.Groups, all.Email, all.Name = all.Roles || a.Roles, all.Groups || a.Groups, all.Email || a.Email, all.Name || a.Name
		all.UnverifiedEmail = all.UnverifiedEmail || a.UnverifiedEmail
	}
	return all
}

// emailWarnings say, at every start, which emails the identity assertion leaves out or carries
// unverified (ADR-0016, 2026-11-07 amendment).
func emailWarnings(cfg *config.Config, u *config.Upstream, entra bool) []Warning {
	setting := cfg.ValuesOfUpstream(u).Named("assertion-unverified-email")
	switch email := slices.Contains(u.AssertionClaims, "email"); {
	case !email && u.AssertionUnverifiedEmail:
		return []Warning{{Message: setting + " has no effect", Setting: cfg.ValuesOfUpstream(u).Named("assertion-claims"), Fix: "add email to it, or remove " + setting}}
	case email && u.AssertionUnverifiedEmail:
		return []Warning{{Message: "the identity assertion carries emails the IdP has not verified, marked email_verified false", Setting: setting,
			Fix: "the upstream must never authorize on email; use sub"}}
	case email && entra:
		return []Warning{{Message: "Entra never verifies an email, so the identity assertion carries none", Setting: setting,
			Fix: "set it to true to assert Entra's email anyway, marked email_verified false; never authorize on it"}}
	case email:
		return []Warning{{Message: "the identity assertion leaves out emails the IdP has not verified (email_verified)", Setting: setting,
			Fix: "set it to true to assert them anyway, marked email_verified false"}}
	}
	return nil
}

// wireAssertion is the identity assertion for HTTP upstream u (ADR-0016): a minter with the shared
// keys and the upstream as aud; nothing for a stdio upstream.
func wireAssertion(w *wiring, u *config.Upstream, part *upstreamUnit) error {
	k := w.parts.assertionKeys
	if k == nil || u.Command != nil {
		return nil
	}
	var err error
	if part.minter, err = assertion.NewMinter(k, w.cfg.Issuer(), u.URL.String(), assertedClaims(u), time.Now); err != nil {
		return err
	}
	w.log.Info("identity assertion", "reason", "signing with key "+k.SigningKeyID()+" ("+string(k.SigningAlgorithm())+"), keys "+strings.Join(k.KeyIDs(), " "),
		"setting", w.cfg.ValuesOfUpstream(u).Named("assertion-header"), "value", u.AssertionHeader)
	return nil
}
