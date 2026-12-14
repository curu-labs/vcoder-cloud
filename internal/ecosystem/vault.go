package ecosystem

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
)

const vaultCipherPrefix = "enc:v1:"

// Vault encrypts and decrypts user third-party credentials (GitHub/Gitea PATs, OAuth tokens,
// custom MCP headers) at rest using AES-256-GCM so plaintext tokens never sit raw in SQL
// and never enter sandbox environments.
type Vault struct {
	aead cipher.AEAD
}

// NewVault derives a 256-bit AES-GCM key from `masterMaterial`.
// Fails closed when `masterMaterial` is empty: Encrypt and Decrypt return an
// error instead of falling back to a hardcoded development seed.
func NewVault(masterMaterial string) *Vault {
	seed := strings.TrimSpace(masterMaterial)
	if seed == "" {
		return &Vault{}
	}
	key := sha256.Sum256([]byte(seed))
	block, err := aes.NewCipher(key[:])
	for i := range key {
		key[i] = 0
	}
	if err != nil {
		panic(fmt.Sprintf("vault aes init: %v", err))
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(fmt.Sprintf("vault gcm init: %v", err))
	}
	return &Vault{aead: aead}
}

// Enabled reports whether the vault was initialized with key material.
func (v *Vault) Enabled() bool {
	return v != nil && v.aead != nil
}

func (v *Vault) Encrypt(plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	if v == nil || v.aead == nil {
		return "", errors.New("credential vault is not initialized")
	}
	nonce := make([]byte, v.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := v.aead.Seal(nonce, nonce, []byte(plaintext), nil)
	return vaultCipherPrefix + base64.RawStdEncoding.EncodeToString(sealed), nil
}

func (v *Vault) Decrypt(ciphertext string) (string, error) {
	if ciphertext == "" {
		return "", nil
	}
	if v == nil || v.aead == nil {
		return "", errors.New("credential vault is not initialized")
	}
	if !strings.HasPrefix(ciphertext, vaultCipherPrefix) {
		return "", errors.New("unrecognized credential ciphertext prefix")
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(ciphertext, vaultCipherPrefix))
	if err != nil {
		return "", fmt.Errorf("decode credential ciphertext: %w", err)
	}
	ns := v.aead.NonceSize()
	if len(raw) < ns {
		return "", errors.New("credential ciphertext truncated")
	}
	plain, err := v.aead.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		return "", errors.New("decrypt credential failed (master key mismatch or corrupted)")
	}
	return string(plain), nil
}

// MaskSecret returns a safe display hint (e.g. `***a1b2`) without exposing raw secret bytes.
func MaskSecret(secret string) string {
	s := strings.TrimSpace(secret)
	if s == "" {
		return ""
	}
	if len(s) <= 6 {
		return "***"
	}
	return "***" + s[len(s)-4:]
}
