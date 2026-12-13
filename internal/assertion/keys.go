// Package assertion mints the identity assertion: the RFC 9068 access token the proxy sends the
// upstream in place of the client's token, saying who the user is (ADR-0016). It holds the
// assertion signing keys and serves their public half as a JWKS.
package assertion

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/go-jose/go-jose/v4"

	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/secretfile"
)

// maxKeyFile bounds what is read from a key file; a PEM P-256 key is about 250 bytes, a seed-only
// ML-DSA key 128, and OpenSSL's default ML-DSA-87 key, refused with advice, about 6.6 KB.
const maxKeyFile = 16 << 10

// keyIDPattern limits key IDs (file names) to characters that need no escaping in a JWT header.
var keyIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// Keys are the assertion signing keys (ADR-0006 §8: separate from every other key). The key
// whose ID sorts last signs; the others stay in the JWKS, so verifiers holding a cached JWKS keep
// accepting assertions across a rotation.
type Keys struct {
	signing *signingKey
	all     []*signingKey // sorted by ID
}

// signingKey is one key file's key. alg is what it signs with, decided by its type in parseKey and
// nowhere else: ES256 for P-256, ML-DSA-44, -65 or -87 for an ML-DSA key (#817).
type signingKey struct {
	id  string
	key crypto.Signer // *ecdsa.PrivateKey or *mldsa.PrivateKey
	alg jose.SignatureAlgorithm
}

// LoadKeys reads every key file in dir: a PEM P-256 private key (PKCS#8 "PRIVATE KEY", or the
// "EC PRIVATE KEY" that `openssl ecparam -genkey` writes) or a seed-only ML-DSA key (PKCS#8), its
// file name the key ID. Dotfiles and
// directories are skipped (Kubernetes secret volumes hold `..data` entries). check is the secret
// file permission check (ADR-0018 §11), run on each file before it is read. As with the sealing
// keys, a world-writable key file is refused, and so is a world-writable directory unless it is on
// a read-only mount; --dev relaxes neither. Any bad file fails the whole load, naming the file by its
// key ID, never the directory's path (security invariant 2); check's error must be a *fs.PathError
// or name no path.
func LoadKeys(dir string, check func(path string) error) (*Keys, error) {
	di, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("assertion key directory: %w", logging.FileError(err))
	}
	// A Kubernetes secret volume is a read-only tmpfs whose root is mode 1777; nobody can add a
	// key to it.
	if worldWritable(di) && !readOnlyFS(dir) {
		return nil, errors.New("assertion key directory is world-writable; anyone could add a key")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("assertion key directory: %w", logging.FileError(err))
	}
	k := &Keys{}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		path := filepath.Join(dir, name)
		fi, err := os.Stat(path) // follows symlinks
		if err != nil {
			return nil, fmt.Errorf("assertion key file %q: %w", name, logging.FileError(err))
		}
		if fi.IsDir() {
			continue
		}
		if worldWritable(fi) {
			return nil, fmt.Errorf("assertion key file %q is world-writable", name)
		}
		if !keyIDPattern.MatchString(name) {
			return nil, fmt.Errorf("assertion key file %q: the name is the key ID and must match %s", name, keyIDPattern)
		}
		if err := check(path); err != nil {
			return nil, fmt.Errorf("assertion key file %q: %w", name, logging.FileError(err))
		}
		key, alg, err := readKey(path, name)
		if err != nil {
			return nil, err
		}
		k.all = append(k.all, &signingKey{id: name, key: key, alg: alg})
	}
	if len(k.all) == 0 {
		return nil, errors.New("assertion key directory has no key files")
	}
	sort.Slice(k.all, func(i, j int) bool { return k.all[i].id < k.all[j].id })
	k.signing = k.all[len(k.all)-1]
	return k, nil
}

// readOnlyFS is secretfile.ReadOnlyFS; tests replace it.
var readOnlyFS = secretfile.ReadOnlyFS

// worldWritable is the permission refused whatever the check allows: anyone could replace the key.
func worldWritable(fi os.FileInfo) bool { return fi.Mode().Perm()&0o002 != 0 }

var errNotP256 = errors.New("want an ECDSA P-256 private key (ES256) or a seed-only ML-DSA private key (ML-DSA-44, -65 or -87)")

func readKey(path, name string) (crypto.Signer, jose.SignatureAlgorithm, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the operator's key directory
	if err != nil {
		return nil, "", fmt.Errorf("assertion key file %q: %w", name, logging.FileError(err))
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	if err != nil {
		return nil, "", fmt.Errorf("assertion key file %q: %w", name, logging.FileError(err))
	}
	if len(raw) > maxKeyFile {
		return nil, "", fmt.Errorf("assertion key file %q: larger than %d bytes", name, maxKeyFile)
	}
	key, alg, err := parseKey(raw)
	if err != nil {
		// The error never quotes the file's content: it is a private key.
		return nil, "", fmt.Errorf("assertion key file %q: %w", name, err)
	}
	return key, alg, nil
}

// parseKey is the one place a key's type decides its algorithm (#817): a P-256 key signs ES256, an
// ML-DSA key the algorithm of its parameter set. Any other key is refused.
func parseKey(raw []byte) (crypto.Signer, jose.SignatureAlgorithm, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, "", errors.New("not PEM; create one with: openssl ecparam -name prime256v1 -genkey -noout")
	}
	var key any
	var err error
	switch block.Type {
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, "", mldsaFormError(block.Bytes)
		}
	case "EC PRIVATE KEY":
		if key, err = x509.ParseECPrivateKey(block.Bytes); err != nil {
			return nil, "", errNotP256
		}
	default:
		return nil, "", fmt.Errorf("PEM block %q: %w", block.Type, errNotP256)
	}
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		if k.Curve == elliptic.P256() {
			return k, jose.ES256, nil
		}
	case *mldsa.PrivateKey:
		if alg, ok := mldsaAlgs[k.PublicKey().Parameters()]; ok {
			return k, alg, nil
		}
	}
	return nil, "", errNotP256
}

// mldsaAlgs is each ML-DSA parameter set's JWS algorithm (RFC 9964).
var mldsaAlgs = map[mldsa.Parameters]jose.SignatureAlgorithm{
	mldsa.MLDSA44(): jose.MLDSA44, mldsa.MLDSA65(): jose.MLDSA65, mldsa.MLDSA87(): jose.MLDSA87}

// The ML-DSA algorithm identifiers (RFC 9881): id-ml-dsa-44, -65 and -87.
var mldsaOIDs = []asn1.ObjectIdentifier{{2, 16, 840, 1, 101, 3, 4, 3, 17}, {2, 16, 840, 1, 101, 3, 4, 3, 18}, {2, 16, 840, 1, 101, 3, 4, 3, 19}}

const mldsaSeedOnly = "openssl genpkey -algorithm ML-DSA-65 -provparam ml-dsa.output_formats=seed-only"

var (
	// errMLDSASeedAndExpanded is OpenSSL's default ML-DSA key, which Go refuses (RFC 9881's "both").
	errMLDSASeedAndExpanded = errors.New("an ML-DSA key with both its seed and its expanded key; want seed-only: convert it with " +
		"openssl pkey -in <this file> -provparam ml-dsa.output_formats=seed-only -out <a new key ID>, or create one with " + mldsaSeedOnly)
	// errMLDSAExpandedOnly holds no seed, so it cannot be converted.
	errMLDSAExpandedOnly = errors.New("an ML-DSA key without its seed, which cannot be converted; want seed-only: create one with " + mldsaSeedOnly)
)

// mldsaFormError says why a PKCS#8 key Go would not parse was refused: an ML-DSA key in a form other
// than seed-only gets the way to a seed-only one, anything else errNotP256.
func mldsaFormError(der []byte) error {
	var p struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}
	if rest, err := asn1.Unmarshal(der, &p); err != nil || len(rest) != 0 ||
		!slices.ContainsFunc(mldsaOIDs, p.Algorithm.Algorithm.Equal) || len(p.PrivateKey) == 0 {
		return errNotP256
	}
	switch p.PrivateKey[0] { // the ML-DSA-PrivateKey CHOICE (RFC 9881 §6)
	case 0x30: // both: a SEQUENCE of the seed and the expanded key
		return errMLDSASeedAndExpanded
	case 0x04: // expandedKey: an OCTET STRING
		return errMLDSAExpandedOnly
	}
	return errNotP256
}

// SigningKeyID is the ID of the key that signs new assertions.
func (k *Keys) SigningKeyID() string { return k.signing.id }

// SigningAlgorithm is what new assertions are signed with: the signing key's algorithm.
func (k *Keys) SigningAlgorithm() jose.SignatureAlgorithm { return k.signing.alg }

// SignsMLDSA reports whether an ML-DSA key signs new assertions.
func (k *Keys) SignsMLDSA() bool { return k.signing.isMLDSA() }

// HasMLDSA reports whether any loaded key is an ML-DSA key, so MLDSAJWKS has keys to serve.
func (k *Keys) HasMLDSA() bool { return slices.ContainsFunc(k.all, (*signingKey).isMLDSA) }

// isMLDSA is the one partition of the keys: an ML-DSA key goes only in MLDSAJWKS, every other key
// (ES256) only in JWKS.
func (s *signingKey) isMLDSA() bool { return s.alg != jose.ES256 }

// KeyIDs lists every loaded key ID, sorted.
func (k *Keys) KeyIDs() []string {
	ids := make([]string, len(k.all))
	for i, s := range k.all {
		ids[i] = s.id
	}
	return ids
}
