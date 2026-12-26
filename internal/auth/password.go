package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// The parameters are the OWASP minimum for Argon2id. They are stored with each
// hash, so they can grow later and old hashes still work.
const (
	argonMemory  = 19 * 1024
	argonTime    = 2
	argonThreads = 1
	argonSalt    = 16
	argonKey     = 32

	minPassword = 15
	maxPassword = 256
)

var encoding = base64.RawStdEncoding

// CheckPassword applies the length rule. NIST SP 800-63B-4 asks for 15
// characters when the password is the only factor, and for no other rule.
func CheckPassword(password string) error {
	if length := utf8.RuneCountInString(password); length < minPassword || length > maxPassword {
		return fmt.Errorf("the password must have %d to %d characters", minPassword, maxPassword)
	}
	return nil
}

// HashPassword returns a string with the hash, the salt, and the parameters.
func HashPassword(password string) (string, error) {
	salt := make([]byte, argonSalt)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("create salt: %w", err)
	}
	hash := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKey)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime, argonThreads, encoding.EncodeToString(salt), encoding.EncodeToString(hash)), nil
}

var errPasswordHash = errors.New("the stored password hash is damaged")

// VerifyPassword compares a password with a stored hash. Outdated reports that
// the hash uses weaker parameters than new hashes do.
func VerifyPassword(password, stored string) (matches, outdated bool, err error) {
	parts := strings.Split(stored, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, false, errPasswordHash
	}
	var version, memory, passes int
	var threads uint8
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false, false, errPasswordHash
	}
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &passes, &threads); err != nil || memory < 8 || memory > 1<<20 || passes < 1 || passes > 64 || threads < 1 {
		return false, false, errPasswordHash
	}
	salt, saltErr := encoding.DecodeString(parts[4])
	want, hashErr := encoding.DecodeString(parts[5])
	if saltErr != nil || hashErr != nil || len(salt) < 8 || len(want) < 16 || len(want) > 128 {
		return false, false, errPasswordHash
	}
	got := argon2.IDKey([]byte(password), salt, uint32(passes), uint32(memory), threads, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1, memory < argonMemory || passes < argonTime, nil
}

const tokenBytes = 32

// NewToken returns 256 random bits as text, and the hash to store.
func NewToken() (string, []byte, error) {
	value := make([]byte, tokenBytes)
	if _, err := rand.Read(value); err != nil {
		return "", nil, fmt.Errorf("create token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(value)
	return token, HashToken(token), nil
}

// HashToken hashes a random token. The token has 256 bits of entropy, so a slow
// password hash would add nothing.
func HashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}
