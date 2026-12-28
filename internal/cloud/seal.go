// Package cloud holds provider-independent helpers for cloud credential
// storage, reference resolution, and redaction.
package cloud

import (
	"context"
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
	"runtime"
	"strconv"
	"strings"
)

// Sealed is the encrypted representation of one cloud secret field.
type Sealed struct {
	KeyVersion int
	WrapMode   string
	WrappedDEK []byte
	Nonce      []byte
	Ciphertext []byte
}

// KMSWrapper wraps and unwraps data-encryption keys with an external KMS key.
type KMSWrapper interface {
	EncryptDEK(ctx context.Context, plaintext []byte, encryptionContext map[string]string) ([]byte, error)
	DecryptDEK(ctx context.Context, ciphertext []byte, encryptionContext map[string]string) ([]byte, error)
}

// Sealer encrypts and decrypts cloud secret material with envelope encryption
// (AES-256-GCM for data, local AES key or KMS for key wrapping).
type Sealer struct {
	MasterKey []byte // 32-byte local KEK; nil when KMS is used
	KMS       KMSWrapper
	KeyID     string // informational key identifier
}

// Available reports whether secret storage encryption is configured.
func (s *Sealer) Available() bool {
	return s != nil && (len(s.MasterKey) == 32 || s.KMS != nil)
}

const maxSecretFileSize = 1 << 20

func aad(accountID int64, field string) []byte {
	return []byte(strconv.FormatInt(accountID, 10) + "|" + field)
}

func aesGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Wrap seals plaintext bound to (accountID, field) as additional data.
func (s *Sealer) Wrap(ctx context.Context, accountID int64, field string, plaintext []byte) (Sealed, error) {
	if !s.Available() {
		return Sealed{}, errors.New("secrets storage is not configured; set --secrets-key or --secrets-kms-key, or use env:/file: references")
	}
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		return Sealed{}, err
	}
	defer clear(dek)

	dataAEAD, err := aesGCM(dek)
	if err != nil {
		return Sealed{}, err
	}
	nonce := make([]byte, dataAEAD.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return Sealed{}, err
	}
	sealed := Sealed{KeyVersion: 1, Nonce: nonce, Ciphertext: dataAEAD.Seal(nil, nonce, plaintext, aad(accountID, field))}

	switch {
	case s.KMS != nil:
		sealed.WrapMode = "kms"
		sealed.WrappedDEK, err = s.KMS.EncryptDEK(ctx, dek, map[string]string{"kubehunt:cloud_account_id": strconv.FormatInt(accountID, 10)})
		if err != nil {
			return Sealed{}, fmt.Errorf("wrap secret key with KMS: %w", err)
		}
	default:
		sealed.WrapMode = "local"
		keyAEAD, err := aesGCM(s.MasterKey)
		if err != nil {
			return Sealed{}, err
		}
		wrapNonce := make([]byte, keyAEAD.NonceSize())
		if _, err := rand.Read(wrapNonce); err != nil {
			return Sealed{}, err
		}
		sealed.WrappedDEK = append(wrapNonce, keyAEAD.Seal(nil, wrapNonce, dek, aad(accountID, field))...)
	}
	return sealed, nil
}

// Unwrap decrypts a sealed secret. The plaintext slice should be cleared by the
// caller after use (best effort in Go).
func (s *Sealer) Unwrap(ctx context.Context, accountID int64, field string, sealed Sealed) ([]byte, error) {
	if !s.Available() {
		return nil, errors.New("secrets storage is not configured")
	}
	var dek []byte
	switch {
	case sealed.WrapMode == "kms":
		if s.KMS == nil {
			return nil, errors.New("this secret is KMS-encrypted but no --secrets-kms-key is configured on the server")
		}
		plain, err := s.KMS.DecryptDEK(ctx, sealed.WrappedDEK, map[string]string{"kubehunt:cloud_account_id": strconv.FormatInt(accountID, 10)})
		if err != nil {
			return nil, fmt.Errorf("unwrap secret key with KMS: %w", err)
		}
		dek = plain
	case sealed.WrapMode == "local":
		if len(s.MasterKey) != 32 {
			return nil, errors.New("this secret is encrypted with a local master key that is not configured")
		}
		keyAEAD, err := aesGCM(s.MasterKey)
		if err != nil {
			return nil, err
		}
		size := keyAEAD.NonceSize()
		if len(sealed.WrappedDEK) < size {
			return nil, errors.New("sealed data key is truncated")
		}
		dek, err = keyAEAD.Open(nil, sealed.WrappedDEK[:size], sealed.WrappedDEK[size:], aad(accountID, field))
		if err != nil {
			return nil, errors.New("cannot decrypt stored secret (wrong master key or tampered record)")
		}
	default:
		return nil, fmt.Errorf("unknown secret wrap mode %q", sealed.WrapMode)
	}
	defer clear(dek)
	dataAEAD, err := aesGCM(dek)
	if err != nil {
		return nil, err
	}
	plain, err := dataAEAD.Open(nil, sealed.Nonce, sealed.Ciphertext, aad(accountID, field))
	if err != nil {
		return nil, errors.New("cannot decrypt stored secret (wrong key, field binding mismatch, or tampered record)")
	}
	return plain, nil
}

// LoadMasterKey parses --secrets-key (env:NAME or file:/path). File permissions
// must not grant group/other access on POSIX systems.
func LoadMasterKey(source string) ([]byte, error) {
	kind, value, ok := strings.Cut(source, ":")
	if !ok || value == "" {
		return nil, errors.New("secrets key must be env:NAME or file:/path")
	}
	var raw []byte
	switch kind {
	case "env":
		text := os.Getenv(value)
		if text == "" {
			return nil, errors.New("secrets key environment variable is empty")
		}
		raw = []byte(text)
	case "file":
		info, err := os.Stat(value)
		if err != nil {
			return nil, errors.New("secrets key file is not readable")
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
			return nil, errors.New("secrets key file must have 0600 permissions")
		}
		data, err := os.ReadFile(value)
		if err != nil {
			return nil, errors.New("secrets key file is not readable")
		}
		raw = []byte(strings.TrimRight(string(data), "\r\n"))
	default:
		return nil, errors.New("secrets key must be env:NAME or file:/path")
	}
	defer func() {
		// caller holds a copy
	}()
	return normalizeKeyBytes(raw)
}

func normalizeKeyBytes(raw []byte) ([]byte, error) {
	trimmed := strings.TrimSpace(string(raw))
	if decoded, err := hex.DecodeString(trimmed); err == nil && len(decoded) == 32 {
		return decoded, nil
	}
	if decoded, err := base64.StdEncoding.DecodeString(trimmed); err == nil && len(decoded) == 32 {
		return decoded, nil
	}
	if len(raw) == 32 {
		out := make([]byte, 32)
		copy(out, raw)
		return out, nil
	}
	return nil, errors.New("secrets key must decode to exactly 32 bytes (AES-256)")
}

// ResolveSecretRef resolves env:NAME or file:NAME where file references are
// sandboxed to rootDir. Errors never echo the requested path or file content.
func ResolveSecretRef(ref, rootDir string) (string, error) {
	kind, name, ok := strings.Cut(ref, ":")
	if !ok || name == "" {
		return "", errors.New("write env:NAME or file:NAME for a secret reference, and not the secret itself")
	}
	switch kind {
	case "env":
		value := os.Getenv(name)
		if value == "" {
			return "", errors.New("the referenced environment variable is empty")
		}
		return value, nil
	case "file":
		if rootDir == "" {
			return "", errors.New("secret files are not enabled: no --cloud-secrets-dir is configured")
		}
		value, err := readSandboxedSecretFile(rootDir, name)
		if err != nil {
			return "", err
		}
		return value, nil
	default:
		return "", errors.New("secret reference must start with env: or file:")
	}
}

var errUnreadableSecretFile = errors.New("secret file is not readable inside the configured secrets directory")

func readSandboxedSecretFile(rootDir, name string) (string, error) {
	if filepath.IsAbs(name) || filepath.VolumeName(name) != "" || strings.HasPrefix(name, `\\`) || strings.HasPrefix(name, "//") {
		return "", errUnreadableSecretFile
	}
	cleanRoot, err := filepath.Abs(filepath.Clean(rootDir))
	if err != nil {
		return "", errUnreadableSecretFile
	}
	target := filepath.Join(cleanRoot, filepath.FromSlash(name))
	rel, err := filepath.Rel(cleanRoot, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errUnreadableSecretFile
	}
	resolvedRoot, err := filepath.EvalSymlinks(cleanRoot)
	if err != nil {
		return "", errUnreadableSecretFile
	}
	resolvedTarget, err := filepath.EvalSymlinks(target)
	if err != nil {
		return "", errUnreadableSecretFile
	}
	rel, err = filepath.Rel(resolvedRoot, resolvedTarget)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errUnreadableSecretFile
	}
	// Check file type before opening so FIFOs and devices never block os.Open.
	info, err := os.Stat(resolvedTarget)
	if err != nil || !info.Mode().IsRegular() || info.Size() >= maxSecretFileSize {
		return "", errUnreadableSecretFile
	}
	file, err := os.Open(resolvedTarget)
	if err != nil {
		return "", errUnreadableSecretFile
	}
	defer file.Close()
	stat, err := file.Stat()
	if err != nil || !stat.Mode().IsRegular() {
		return "", errUnreadableSecretFile
	}
	data, err := io.ReadAll(io.LimitReader(file, maxSecretFileSize))
	if err != nil {
		return "", errUnreadableSecretFile
	}
	text := string(data)
	// Trim at most one trailing newline.
	text = strings.TrimSuffix(text, "\n")
	text = strings.TrimSuffix(text, "\r")
	if text == "" {
		return "", errUnreadableSecretFile
	}
	return text, nil
}
