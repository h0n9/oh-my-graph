package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
)

const (
	pbkdf2Iterations = 600_000
	saltSize         = 16
	aesKeySize       = 32 // AES-256
)

// deriveKey runs PBKDF2-HMAC-SHA256 over passphrase and salt to produce an
// AES-256 key. This is expensive by design (tens to hundreds of ms) to slow
// down offline brute-force against a stolen file -- callers must derive it
// once per (passphrase, salt) pair and cache the result; never call this
// per-request.
func deriveKey(passphrase string, salt []byte) ([]byte, error) {
	return pbkdf2.Key(sha256.New, passphrase, salt, pbkdf2Iterations, aesKeySize)
}

// newSalt returns a fresh random salt for a new encrypted file. It is a
// variable only so tests can pin it (see TestMain); production never
// reassigns it.
var newSalt = func() ([]byte, error) {
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	return salt, nil
}

// deriveKeyFunc is what the server calls to derive its file key. It is a
// variable only so tests can memoize it (see TestMain); production never
// reassigns it.
var deriveKeyFunc = deriveKey

// encryptBlob encrypts plaintext with AES-256-GCM under key, binding aad,
// with a fresh random nonce. Returns nonce || ciphertext+tag.
func encryptBlob(key, aad, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("new cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("new gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("read nonce: %w", err)
	}
	return gcm.Seal(nonce, nonce, plaintext, aad), nil
}

// hashToken returns the hex-encoded SHA-256 digest of token, used as the
// refreshTokens map/persisted-file key instead of the raw token value --
// defense in depth so that a leaked persisted file or a memory-only leak
// (core dump, swap, host-level inspection) yields only hashes, not directly
// usable credentials. A plain unkeyed hash is sufficient here (no salt or
// HMAC needed, unlike password hashing): refresh tokens are 256-bit values
// that look uniformly random to anyone without the server's keys -- either
// from randomToken(32) or from deriveSuccessor -- not low-entropy/guessable
// secrets, so neither dictionary nor rainbow-table attacks apply -- SHA-256
// preimage resistance alone makes reversing the hash infeasible.
func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// decryptBlob reverses encryptBlob; returns an error on auth-tag mismatch
// (wrong key, wrong aad, or corruption). The error is always the opaque
// stdlib AEAD error -- never include key/passphrase material when wrapping
// or logging it.
func decryptBlob(key, aad, blob []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("new cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("new gcm: %w", err)
	}
	if len(blob) < gcm.NonceSize() {
		return nil, fmt.Errorf("blob too short")
	}
	nonce, ciphertext := blob[:gcm.NonceSize()], blob[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ciphertext, aad)
}

// successorKeyLabel is the HKDF info string that domain-separates the successor
// key from the AES-GCM file key it is derived from, so the one PBKDF2 output is
// never used directly for two different primitives.
const successorKeyLabel = "oh-my-graph/refresh-successor-key/v1"

// deriveSuccessorKey derives, from the file encryption key, the key that
// deriveSuccessor uses. Deriving it (instead of storing one) means it is
// stable across restarts for as long as the encrypted token file can be read,
// and it changes together with the owner passphrase, exactly like the file.
func deriveSuccessorKey(encKey []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, encKey, nil, successorKeyLabel, 32)
}

// deriveSuccessor returns the refresh token that replaces predecessor: an
// HMAC-SHA256 over the predecessor and that token's own random nonce,
// base64url-encoded like randomToken(32). It is a pure function of its inputs,
// so redeeming a refresh token again returns the very same successor, and only
// SHA-256 digests ever need storing -- the server still never holds a raw
// refresh token. Without the key it is indistinguishable from a random token.
//
// The nonce lives only in the predecessor's own entry and disappears when that
// entry is purged (on the next save or prune after its replay window ends,
// or when the file is loaded). That bounds the derivation: holding the key
// and an old raw token is not enough to compute the chain forward to the
// current token, because the nonces needed for that are gone. (A token loaded
// from a file written before nonces existed has an empty one, so its first
// hop is computable from the key; later hops are not.)
func deriveSuccessor(key []byte, predecessor, nonce string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(predecessor))
	mac.Write([]byte{0}) // separator: a raw token is base64url and never contains NUL
	mac.Write([]byte(nonce))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
