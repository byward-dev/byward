package token

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/secretfile"
)

// KeySize is the length of a sealing key: AES-256.
const KeySize = 32

// maxKeyFile bounds what is read from a key file; a valid one is 44 base64 characters plus a
// newline.
const maxKeyFile = 1 << 10

// keyIDPattern limits key IDs (file names) to characters that need no escaping anywhere and to a
// length that fits the token header.
var keyIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// KeyRing holds the sealing keys loaded from a directory (ADR-0007 §5, ADR-0020 §3). Every key
// opens tokens; the key whose ID sorts last seals new ones, so adding a newer file and restarting
// rotates while older tokens stay valid.
type KeyRing struct {
	signing *key
	byID    map[string]*key
}

type key struct {
	id string
	// derived holds one AEAD per purpose, each under a key derived from the ring key (derive). The
	// ring key itself seals and opens nothing, and is not kept once the purposes' keys are derived.
	derived map[Purpose]cipher.AEAD
}

// seal seals plain for purpose p with p's derived key, appending to dst. The AEAD makes the random
// nonce.
func (k *key) seal(p Purpose, dst, plain, ad []byte) []byte {
	return k.derived[p].Seal(dst, nil, plain, ad) //nolint:gosec // G407: NewGCMWithRandomNonce makes the nonce; nil is required
}

// open opens what was sealed for purpose p, with p's derived key only. What the ring key itself
// sealed, before #985, does not open.
func (k *key) open(p Purpose, sealed, ad []byte) ([]byte, error) {
	return k.derived[p].Open(nil, nil, sealed, ad)
}

// derivationContext is the Context of the fixed input data each purpose's key is derived with.
// Changing it changes every derived key.
const derivationContext = "byward sealing key, format 1"

// derive returns purpose p's AES-256 key from the ring key's material.
func derive(material []byte, p Purpose) ([]byte, error) {
	return kdf(material, fixedData(p), KeySize)
}

// fixedData is SP 800-108's Label || 0x00 || Context || [L]2 for purpose p: the purpose, a zero
// byte, derivationContext, and the key length in bits as 16 bits, big-endian. No purpose holds a zero
// byte, so no two purposes share fixed data, and their keys are separate (SP 800-108r1-upd1 §6.5).
func fixedData(p Purpose) string {
	b := append([]byte(p), 0)
	b = append(b, derivationContext...)
	return string(binary.BigEndian.AppendUint16(b, KeySize*8))
}

// kdf derives n bytes from kin and fixed with the KDF in feedback mode of NIST SP 800-108r1-upd1 §4.2:
// HMAC-SHA256, an empty IV ("It may be an empty string", §4) and an 8-bit counter after the fixed
// data. crypto/hkdf's Expand computes exactly that, inside Go's FIPS 140 module, whose ACVP tests
// run it as their feedback-mode KDF.
func kdf(kin []byte, fixed string, n int) ([]byte, error) {
	return hkdf.Expand(sha256.New, kin, fixed, n)
}

// newAEAD is AES-256-GCM with a random 96-bit nonce under k.
func newAEAD(k []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// LoadKeyRing reads every key file in dir. The file name is the key ID; the content is the
// standard base64 encoding of KeySize random bytes, for example from
// `openssl rand -base64 32`. Dotfiles and directories are skipped (Kubernetes secret volumes hold
// `..data` entries). check is the secret file permission check (ADR-0018 §11), run on each file
// before it is read: the sealing keys are secret files like any other. A world-writable key file is
// refused, and so is a world-writable directory unless it is on a read-only mount; --dev relaxes
// neither. Any bad file fails the whole load, naming the file by its key ID, never the directory's
// path (security invariant 2); check's error must be a *fs.PathError or name no path.
func LoadKeyRing(dir string, check func(path string) error) (*KeyRing, error) {
	di, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("token: key directory: %w", logging.FileError(err))
	}
	// Kubernetes mounts secret volumes as a read-only tmpfs whose root is mode 1777, so the mode
	// alone would reject the most common deployment; on a read-only mount nobody can add a key.
	if worldWritable(di) && !readOnlyFS(dir) {
		return nil, errors.New("token: key directory is world-writable; anyone could add a key")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("token: key directory: %w", logging.FileError(err))
	}
	r := &KeyRing{byID: map[string]*key{}}
	var ids []string
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		path := filepath.Join(dir, name)
		fi, err := os.Stat(path) // follows symlinks
		if err != nil {
			return nil, fmt.Errorf("token: key file %q: %w", name, logging.FileError(err))
		}
		if fi.IsDir() {
			continue
		}
		if worldWritable(fi) {
			return nil, fmt.Errorf("token: key file %q is world-writable", name)
		}
		if !keyIDPattern.MatchString(name) {
			return nil, fmt.Errorf("token: key file %q: the name is the key ID and must match %s", name, keyIDPattern)
		}
		if err := check(path); err != nil {
			return nil, fmt.Errorf("token: key file %q: %w", name, logging.FileError(err))
		}
		k, err := readKey(path, name)
		if err != nil {
			return nil, err
		}
		r.byID[name] = k
		ids = append(ids, name)
	}
	if len(ids) == 0 {
		return nil, errors.New("token: key directory has no key files")
	}
	sort.Strings(ids)
	r.signing = r.byID[ids[len(ids)-1]]
	return r, nil
}

// readOnlyFS is secretfile.ReadOnlyFS; tests replace it.
var readOnlyFS = secretfile.ReadOnlyFS

// worldWritable is refused even when check passes, as under --dev: anyone could replace a key file or
// add one to the directory.
func worldWritable(fi os.FileInfo) bool { return fi.Mode().Perm()&0o002 != 0 }

func readKey(path, id string) (*key, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the operator's key directory
	if err != nil {
		return nil, fmt.Errorf("token: key file %q: %w", id, logging.FileError(err))
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	if err != nil {
		return nil, fmt.Errorf("token: key file %q: cannot read: %w", id, logging.FileError(err))
	}
	material, err := decodeKey(raw)
	if err != nil {
		return nil, fmt.Errorf("token: key file %q: %w", id, err)
	}
	defer clear(material)
	k, err := newKey(id, material)
	if err != nil {
		return nil, fmt.Errorf("token: key file %q: %w", id, err)
	}
	return k, nil
}

// newKey is the key id over material: one AEAD per purpose, each under its derived key. The ring
// key itself seals and opens nothing (#985).
func newKey(id string, material []byte) (*key, error) {
	k := &key{id: id, derived: make(map[Purpose]cipher.AEAD, len(purposes))}
	for _, p := range purposes {
		dk, err := derive(material, p)
		if err != nil {
			return nil, err
		}
		k.derived[p], err = newAEAD(dk)
		clear(dk)
		if err != nil {
			return nil, err
		}
	}
	return k, nil
}

// EphemeralKeyID is the ID of NewEphemeralKeyRing's one key.
const EphemeralKeyID = "ephemeral"

// NewEphemeralKeyRing is a ring of one random key, made now and never written anywhere: what it
// seals opens in this process only, and nowhere after a restart. It is for what must be sealed when
// the proxy has no key directory, without authentication: a gateway resource's MCP session state
// (ADR-0036 §17, P5-6).
func NewEphemeralKeyRing() (*KeyRing, error) {
	material := make([]byte, KeySize)
	defer clear(material)
	if _, err := rand.Read(material); err != nil {
		return nil, err
	}
	k, err := newKey(EphemeralKeyID, material)
	if err != nil {
		return nil, err
	}
	return &KeyRing{signing: k, byID: map[string]*key{EphemeralKeyID: k}}, nil
}

// SigningKeyID is the ID of the key that seals new tokens.
func (r *KeyRing) SigningKeyID() string { return r.signing.id }

// KeyIDs lists every loaded key ID, sorted.
func (r *KeyRing) KeyIDs() []string {
	ids := make([]string, 0, len(r.byID))
	for id := range r.byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

var errUnknownKey = errors.New("token: unknown key ID")

func (r *KeyRing) lookup(id string) (*key, error) {
	if k, ok := r.byID[id]; ok {
		return k, nil
	}
	return nil, errUnknownKey
}

// decodeKey parses the content of a key file into key material.
func decodeKey(raw []byte) ([]byte, error) {
	if len(raw) > maxKeyFile {
		return nil, errors.New("too large for a key")
	}
	material, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, fmt.Errorf("not base64 (want `openssl rand -base64 %d`)", KeySize)
	}
	if len(material) != KeySize {
		return nil, fmt.Errorf("%d bytes, want %d (`openssl rand -base64 %d`)", len(material), KeySize, KeySize)
	}
	if bytes.Count(material, material[:1]) == KeySize {
		return nil, errors.New("every byte is the same; generate a random key")
	}
	return material, nil
}
