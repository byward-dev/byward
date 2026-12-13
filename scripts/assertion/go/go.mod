// The identity assertion contract lane's EC-only verifier (scripts/assertion/run.sh, #817). It stands
// for a user's verifier that predates ML-DSA, so go-jose stays at v4.1.7, the last release before
// v4.1.8 added ML-DSA (AKP keys, RFC 9964); verify.go fails if this go-jose reads an AKP key.
// Do not bump it: Dependabot does not watch this directory (.github/dependabot.yml).
module byward.dev/assertion-contract-go

go 1.27

require github.com/go-jose/go-jose/v4 v4.1.7
