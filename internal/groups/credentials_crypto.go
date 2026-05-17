package groups

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// AESGCMSeal envelope-encrypts secret payloads using a static 32-byte
// key read from disk. It's a 60-line replacement for the much richer
// internal/factory KEK; we kept the dependency boundary clean instead
// of importing the factory package into groups.
//
// On-disk format: 32 raw key bytes (mode 0600) OR a hex string with
// `kek=` prefix — readKEKFile accepts both so operators can paste a
// hex secret if they prefer.
//
// On-wire format for sealed payloads:
//
//	base64( <12-byte nonce> || aes-gcm-ciphertext || 16-byte tag )
type AESGCMSeal struct {
	gcm cipher.AEAD
}

// LoadAESGCMSeal opens the KEK at path. When path is empty, returns
// nil with no error — the caller decides whether to treat that as
// "credential storage disabled" or fatal.
//
// When autoMint is true and path doesn't exist, generates a fresh
// 32-byte random key, writes it with mode 0600, and proceeds. The
// parent directory must already exist.
func LoadAESGCMSeal(path string, autoMint bool) (*AESGCMSeal, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	key, err := readKEKFile(path, autoMint)
	if err != nil {
		return nil, fmt.Errorf("kek %s: %w", path, err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("aes-gcm: %w", err)
	}
	return &AESGCMSeal{gcm: gcm}, nil
}

func readKEKFile(path string, autoMint bool) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) || !autoMint {
			return nil, err
		}
		// Auto-mint.
		key := make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, key); err != nil {
			return nil, fmt.Errorf("mint kek: %w", err)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, key, 0o600); err != nil {
			return nil, fmt.Errorf("write kek: %w", err)
		}
		return key, nil
	}
	// Accept either raw 32 bytes or a "kek=<hex>" file.
	if len(b) == 32 {
		return b, nil
	}
	s := strings.TrimSpace(string(b))
	if strings.HasPrefix(s, "kek=") {
		s = strings.TrimPrefix(s, "kek=")
	}
	if decoded, err := hex.DecodeString(s); err == nil && len(decoded) == 32 {
		return decoded, nil
	}
	return nil, errors.New("kek file: expected 32 raw bytes or 64 hex chars")
}

// Seal encrypts plaintext and returns the base64-encoded envelope.
func (s *AESGCMSeal) Seal(plaintext []byte) (string, error) {
	if s == nil {
		return "", errors.New("credential seal not configured")
	}
	nonce := make([]byte, s.gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("nonce: %w", err)
	}
	ct := s.gcm.Seal(nil, nonce, plaintext, nil)
	out := make([]byte, 0, len(nonce)+len(ct))
	out = append(out, nonce...)
	out = append(out, ct...)
	return base64.StdEncoding.EncodeToString(out), nil
}

// Open decrypts an envelope previously produced by Seal.
func (s *AESGCMSeal) Open(envelope string) ([]byte, error) {
	if s == nil {
		return nil, errors.New("credential seal not configured")
	}
	if envelope == "" {
		return nil, errors.New("empty envelope")
	}
	raw, err := base64.StdEncoding.DecodeString(envelope)
	if err != nil {
		return nil, fmt.Errorf("envelope b64: %w", err)
	}
	ns := s.gcm.NonceSize()
	if len(raw) < ns+16 {
		return nil, errors.New("envelope too short")
	}
	nonce, ct := raw[:ns], raw[ns:]
	return s.gcm.Open(nil, nonce, ct, nil)
}
