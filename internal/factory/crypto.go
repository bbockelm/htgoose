// Two-level envelope encryption for factory credentials.
//
// The factory persists a per-target SSH password, private key, or
// passphrase. We want those bytes to be:
//
//   - encrypted at rest inside the SQLite database (so an operator
//     who can read htgoose.sqlite cannot recover credentials), and
//   - separable from the database itself (so an operator can ship the
//     SQLite file around for debugging without leaking secrets).
//
// To do both we keep the *key-encryption key* (KEK) in a separate file
// pointed to by the HTGOOSE_FACTORY_KEK_FILE config knob (read at
// startup, never written back). For each stored credential we mint a
// random *data-encryption key* (DEK), encrypt the plaintext with the
// DEK, then encrypt the DEK with the KEK. Both halves live in the
// `factory_target_credentials` row.
//
// All crypto is AES-256-GCM with a fresh 12-byte nonce per ciphertext;
// the nonce is prepended to the ciphertext blob.
package factory

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/crypto/hkdf"
)

// kekLength is the byte length of the master key. AES-256 → 32 bytes.
const kekLength = 32

// gcmNonceLength is the standard 12-byte GCM nonce length.
const gcmNonceLength = 12

// KEK is the daemon's key-encryption key, held in memory for the
// lifetime of the process. Use LoadKEK or NewKEK to construct one.
type KEK struct {
	bytes []byte // exactly kekLength bytes
}

// NewKEK mints a fresh random KEK suitable for AES-256.
func NewKEK() (*KEK, error) {
	b := make([]byte, kekLength)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, fmt.Errorf("factory: mint KEK: %w", err)
	}
	return &KEK{bytes: b}, nil
}

// LoadKEK reads a KEK from a file on disk. The file must contain
// either exactly kekLength raw bytes or 2*kekLength hex-encoded bytes
// (with optional trailing whitespace).
//
// If createIfMissing is true and the file does not yet exist, a fresh
// KEK is minted and written out with mode 0600. The parent directory
// must already exist; we do not auto-mkdir to avoid clobbering an
// operator-provided path.
func LoadKEK(path string, createIfMissing bool) (*KEK, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) && createIfMissing {
		k, err := NewKEK()
		if err != nil {
			return nil, err
		}
		// Write hex form for readability; the parser accepts both.
		hexed := []byte(hex.EncodeToString(k.bytes) + "\n")
		if err := os.WriteFile(path, hexed, 0o600); err != nil {
			return nil, fmt.Errorf("factory: write KEK to %s: %w", path, err)
		}
		return k, nil
	}
	if err != nil {
		return nil, fmt.Errorf("factory: read KEK from %s: %w", path, err)
	}
	// Strip trailing whitespace/newlines.
	trimmed := data
	for len(trimmed) > 0 {
		c := trimmed[len(trimmed)-1]
		if c == '\n' || c == '\r' || c == ' ' || c == '\t' {
			trimmed = trimmed[:len(trimmed)-1]
			continue
		}
		break
	}
	switch len(trimmed) {
	case kekLength:
		out := make([]byte, kekLength)
		copy(out, trimmed)
		return &KEK{bytes: out}, nil
	case 2 * kekLength:
		out, err := hex.DecodeString(string(trimmed))
		if err != nil {
			return nil, fmt.Errorf("factory: parse KEK hex: %w", err)
		}
		return &KEK{bytes: out}, nil
	default:
		return nil, fmt.Errorf("factory: KEK file %s has unexpected length %d (want %d raw or %d hex bytes)",
			path, len(trimmed), kekLength, 2*kekLength)
	}
}

// Derive returns a subkey scoped to a specific purpose. Different
// subsystems (credentials, logs, future blob storage) get distinct
// KEKs even though only one master KEK file sits on disk: a leak of
// one subsystem's wrapped DEKs cannot be used to attack another.
//
// HKDF-SHA256 with the master KEK as IKM, an empty salt, and the
// label as info. Output is exactly kekLength bytes (AES-256 size).
// The derivation is deterministic for a given (master KEK, label)
// pair, so an operator restart re-derives the same subkey and old
// wrapped DEKs continue to decrypt.
//
// Labels are caller-supplied strings; we conventionally namespace
// them like "factory:logs", "factory:audit" so different subsystems
// can't accidentally collide. An empty label is rejected — that's
// almost certainly a programming mistake.
func (k *KEK) Derive(label string) (*KEK, error) {
	if k == nil || len(k.bytes) != kekLength {
		return nil, errors.New("factory: Derive called on uninitialised KEK")
	}
	if label == "" {
		return nil, errors.New("factory: Derive requires a non-empty label")
	}
	r := hkdf.New(sha256.New, k.bytes, nil, []byte(label))
	out := make([]byte, kekLength)
	if _, err := io.ReadFull(r, out); err != nil {
		return nil, fmt.Errorf("factory: derive subkey for %q: %w", label, err)
	}
	return &KEK{bytes: out}, nil
}

// WrapAndEncrypt mints a fresh DEK, encrypts the plaintext under it,
// then wraps the DEK under the KEK. Returns the (wrappedDEK, payload)
// pair to persist in factory_target_credentials.
func (k *KEK) WrapAndEncrypt(plaintext []byte) (wrappedDEK, payload []byte, err error) {
	dek := make([]byte, kekLength)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return nil, nil, fmt.Errorf("factory: mint DEK: %w", err)
	}
	payload, err = aesGCMSeal(dek, plaintext)
	if err != nil {
		return nil, nil, fmt.Errorf("factory: seal payload: %w", err)
	}
	wrappedDEK, err = aesGCMSeal(k.bytes, dek)
	if err != nil {
		return nil, nil, fmt.Errorf("factory: wrap DEK: %w", err)
	}
	return wrappedDEK, payload, nil
}

// DecryptWrapped recovers the plaintext from a (wrappedDEK, payload)
// pair previously produced by WrapAndEncrypt against the same KEK.
func (k *KEK) DecryptWrapped(wrappedDEK, payload []byte) ([]byte, error) {
	dek, err := aesGCMOpen(k.bytes, wrappedDEK)
	if err != nil {
		return nil, fmt.Errorf("factory: unwrap DEK: %w", err)
	}
	plaintext, err := aesGCMOpen(dek, payload)
	if err != nil {
		return nil, fmt.Errorf("factory: open payload: %w", err)
	}
	return plaintext, nil
}

func aesGCMSeal(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	// Prepend nonce so the ciphertext is self-describing.
	out := make([]byte, 0, len(nonce)+len(plaintext)+gcm.Overhead())
	out = append(out, nonce...)
	out = gcm.Seal(out, nonce, plaintext, nil)
	return out, nil
}

func aesGCMOpen(key, blob []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(blob) < gcm.NonceSize()+gcm.Overhead() {
		return nil, errors.New("factory: ciphertext too short")
	}
	nonce := blob[:gcm.NonceSize()]
	return gcm.Open(nil, nonce, blob[gcm.NonceSize():], nil)
}
