package assertion

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// JWKS is the public half of every ES256 key, for verifiers. It never holds an ML-DSA key, whichever
// key signs: an AKP key in the same set makes many verifiers refuse the whole set, and so stop
// verifying ES256 too (#789). MLDSAJWKS holds those.
func (k *Keys) JWKS() jose.JSONWebKeySet { return k.set(false) }

// MLDSAJWKS is the public half of every ML-DSA key (kty AKP, RFC 9964, each with its alg), served
// apart from JWKS.
func (k *Keys) MLDSAJWKS() jose.JSONWebKeySet { return k.set(true) }

func (k *Keys) set(mldsa bool) jose.JSONWebKeySet {
	set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{}}
	for _, s := range k.all {
		if s.isMLDSA() == mldsa {
			set.Keys = append(set.Keys, jose.JSONWebKey{Key: s.key.Public(), KeyID: s.id, Algorithm: string(s.alg), Use: "sig"})
		}
	}
	return set
}

// JWKSHandler serves set (ADR-0016 §3), cacheable for JWKSCache.
func JWKSHandler(set jose.JSONWebKeySet) http.Handler {
	body, err := json.Marshal(set)
	cacheControl := "public, max-age=" + strconv.Itoa(int(JWKSCache/time.Second))
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", cacheControl)
		_, _ = w.Write(body)
	})
}
