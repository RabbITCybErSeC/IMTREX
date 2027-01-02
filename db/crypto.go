package db

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/RabbITCybErSeC/IMTREX/config"
)

const (
	encryptedPrefix   = "enc:v1:"
	secretKeyBytes    = 32
	settingsAADPrefix = "settings."
	secretKeyFilename = "secret.key"
)

func settingAAD(key string) string {
	return settingsAADPrefix + key
}

// SecretBox holds the AES-256-GCM key used to seal credential-bearing columns.
// A nil SecretBox still opens plaintext, but refuses enc:v1: values (fail closed).
type SecretBox struct {
	aead cipher.AEAD
}

func newSecretBox(key []byte) (*SecretBox, error) {
	if len(key) != secretKeyBytes {
		return nil, fmt.Errorf("secret key must be %d bytes, got %d", secretKeyBytes, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create AES cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM: %w", err)
	}
	return &SecretBox{aead: aead}, nil
}

// NewSecretBox creates a SecretBox from a raw 32-byte key so other storage
// packages can reuse the same sealing implementation.
func NewSecretBox(key []byte) (*SecretBox, error) {
	return newSecretBox(key)
}

// Seal encrypts plaintext with the given AAD. Empty plaintext stays empty so an
// unset credential is still distinguishable from a sealed one.
func (box *SecretBox) Seal(plaintext, aad string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	if box == nil || box.aead == nil {
		return "", errors.New("secret key is not configured")
	}
	nonce := make([]byte, box.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	sealed := box.aead.Seal(nonce, nonce, []byte(plaintext), []byte(aad))
	return encryptedPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

// Open decrypts an enc:v1: value and verifies the AAD. Plaintext passes through
// unchanged. A ciphertext with a missing/wrong key or a different AAD is an error.
func (box *SecretBox) Open(value, aad string) (string, error) {
	if !strings.HasPrefix(value, encryptedPrefix) {
		return value, nil
	}
	if box == nil || box.aead == nil {
		return "", errors.New("encrypted value found but the secret key is not configured")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, encryptedPrefix))
	if err != nil {
		return "", fmt.Errorf("decode ciphertext: %w", err)
	}
	nonceSize := box.aead.NonceSize()
	if len(raw) < nonceSize+box.aead.Overhead() {
		return "", errors.New("ciphertext is too short")
	}
	plain, err := box.aead.Open(nil, raw[:nonceSize], raw[nonceSize:], []byte(aad))
	if err != nil {
		return "", fmt.Errorf("decrypt ciphertext: %w", err)
	}
	return string(plain), nil
}

// loadSecretBox resolves the encryption key from IMTREX_SECRET_KEY, or from
// <key-dir>/secret.key (creating it with 0600 in a 0700 directory if absent).
func loadSecretBox() (*SecretBox, error) {
	if encoded := strings.TrimSpace(os.Getenv("IMTREX_SECRET_KEY")); encoded != "" {
		key, err := parseSecretKey(encoded)
		if err != nil {
			return nil, fmt.Errorf("IMTREX_SECRET_KEY: %w", err)
		}
		return newSecretBox(key)
	}
	key, err := loadOrCreateSecretKeyFile(secretKeyPath())
	if err != nil {
		return nil, err
	}
	return newSecretBox(key)
}

// LoadSecretBox resolves the process SecretBox from IMTREX_SECRET_KEY or the
// active secret.key file so other storage packages share the same key loading rules.
func LoadSecretBox() (*SecretBox, error) {
	return loadSecretBox()
}

func secretKeyPath() string {
	if path := strings.TrimSpace(os.Getenv("IMTREX_SECRET_KEY_FILE")); path != "" {
		return path
	}
	return filepath.Join(config.KeyDir(), secretKeyFilename)
}

// SecretKeyPath returns the active secret.key path used by rotation and isolation checks.
func SecretKeyPath() string {
	return secretKeyPath()
}

func parseSecretKey(encoded string) ([]byte, error) {
	encoded = strings.TrimSpace(encoded)
	if len(encoded) == hex.EncodedLen(secretKeyBytes) {
		if key, err := hex.DecodeString(encoded); err == nil && len(key) == secretKeyBytes {
			return key, nil
		}
	}
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if key, err := encoding.DecodeString(encoded); err == nil && len(key) == secretKeyBytes {
			return key, nil
		}
	}
	return nil, errors.New("secret key must be 32 bytes encoded as 64 hex characters or base64")
}

// ParseSecretKey decodes a 32-byte key encoded as hex or base64.
func ParseSecretKey(encoded string) ([]byte, error) {
	return parseSecretKey(encoded)
}

func loadOrCreateSecretKeyFile(path string) ([]byte, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create secret key directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, fmt.Errorf("tighten secret key directory %s: %w", dir, err)
	}
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing symlink secret key %s", path)
	}
	if data, err := os.ReadFile(path); err == nil {
		key, perr := parseSecretKey(string(data))
		if perr != nil {
			return nil, fmt.Errorf("read secret key %s: %w", path, perr)
		}
		if err := os.Chmod(path, 0o600); err != nil {
			return nil, fmt.Errorf("tighten secret key %s: %w", path, err)
		}
		return key, nil
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read secret key %s: %w", path, err)
	}
	key := make([]byte, secretKeyBytes)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate secret key: %w", err)
	}
	if err := os.WriteFile(path, []byte(hex.EncodeToString(key)+"\n"), 0o600); err != nil {
		return nil, fmt.Errorf("write secret key %s: %w", path, err)
	}
	return key, nil
}
