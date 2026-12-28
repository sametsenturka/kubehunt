package cloud

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestEnvelopeWrapUnwrapAndBinding(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	sealer := &Sealer{MasterKey: key}
	if !sealer.Available() {
		t.Fatal("sealer should be available")
	}
	plaintext := []byte("super-secret-external-id")
	sealed, err := sealer.Wrap(context.Background(), 7, "aws.externalId", plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if string(sealed.Ciphertext) == string(plaintext) || string(sealed.WrappedDEK) == string(plaintext) {
		t.Fatal("plaintext leaked into sealed blobs")
	}
	got, err := sealer.Unwrap(context.Background(), 7, "aws.externalId", sealed)
	if err != nil || string(got) != string(plaintext) {
		t.Fatalf("unwrap = %q, %v", got, err)
	}
	// AAD binding: swapping field or account must fail authentication.
	if _, err := sealer.Unwrap(context.Background(), 7, "aws.secretAccessKey", sealed); err == nil {
		t.Fatal("swapped field name decrypted")
	}
	if _, err := sealer.Unwrap(context.Background(), 99, "aws.externalId", sealed); err == nil {
		t.Fatal("swapped account id decrypted")
	}
	// Wrong master key fails closed.
	wrong := make([]byte, 32)
	other := &Sealer{MasterKey: wrong}
	if _, err := other.Unwrap(context.Background(), 7, "aws.externalId", sealed); err == nil {
		t.Fatal("decrypted with wrong master key")
	}
	// Unconfigured sealer refuses with clear error.
	empty := &Sealer{}
	if _, err := empty.Wrap(context.Background(), 1, "a", plaintext); err == nil || !strings.Contains(err.Error(), "env:") {
		t.Fatalf("unconfigured Wrap error = %v", err)
	}
}

func TestLoadMasterKeyFormatsAndPerms(t *testing.T) {
	t.Setenv("KH_TEST_MASTER", strings.Repeat("ab", 32)) // 64 hex chars = 32 bytes
	key, err := LoadMasterKey("env:KH_TEST_MASTER")
	if err != nil || len(key) != 32 {
		t.Fatalf("hex env key = %d bytes, %v", len(key), err)
	}
	if _, err := LoadMasterKey("env:KH_TEST_MISSING"); err == nil {
		t.Fatal("empty env accepted")
	}
	if runtime.GOOS != "windows" {
		dir := t.TempDir()
		path := filepath.Join(dir, "master.key")
		if err := os.WriteFile(path, []byte(strings.Repeat("01", 32)), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadMasterKey("file:" + path); err == nil || !strings.Contains(err.Error(), "0600") {
			t.Fatalf("0644 key file accepted: %v", err)
		}
	}
}

func TestResolveSecretRefSandbox(t *testing.T) {
	root := t.TempDir()
	t.Setenv("KH_REF_TOKEN", "token-from-env")
	got, err := ResolveSecretRef("env:KH_REF_TOKEN", root)
	if err != nil || got != "token-from-env" {
		t.Fatalf("env ref = %q, %v", got, err)
	}
	if err := os.WriteFile(filepath.Join(root, "aws-ext"), []byte("ext-value\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = ResolveSecretRef("file:aws-ext", root)
	if err != nil || got != "ext-value" {
		t.Fatalf("file ref = %q, %v", got, err)
	}
	outside := filepath.Join(filepath.Dir(root), "outside-secret-"+filepath.Base(root))
	if err := os.WriteFile(outside, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(outside) })
	_ = os.Symlink(outside, filepath.Join(root, "escape-link"))

	bad := []string{
		"file:../outside-secret-" + filepath.Base(root),
		"file:/etc/passwd",
		`file:C:\Windows\win.ini`,
		"file:missing-file",
		"plainsecretvalue",
		"file:escape-link",
	}
	for _, ref := range bad {
		_, err := ResolveSecretRef(ref, root)
		if err == nil {
			t.Fatalf("unsafe ref %q was accepted", ref)
		}
		if strings.Contains(err.Error(), root) || strings.Contains(err.Error(), "win.ini") || strings.Contains(err.Error(), "outside") {
			t.Fatalf("error for %q leaked path details: %v", ref, err)
		}
	}
}

func TestSanitizeErrorStripsPresignedAndBearerTokens(t *testing.T) {
	const signature = "0123456789abcdefCANARY"
	presigned := "https://sts.eu-north-1.amazonaws.com/?Action=GetCallerIdentity&X-Amz-Signature=" + signature
	err := fmt.Errorf("token k8s-aws-v1.CANARYTOKEN123 rejected from %w", &url.Error{Op: "Get", URL: presigned, Err: errors.New("403 Forbidden " + presigned)})
	got := SanitizeError(err)
	for _, needle := range []string{signature, "CANARYTOKEN123", "k8s-aws-v1.C", "X-Amz-Signature=" + signature} {
		if strings.Contains(got, needle) {
			t.Fatalf("sanitized error contains %q: %s", needle, got)
		}
	}
	redacted := RedactSecrets("failure for key supersecretvalue123 here", "supersecretvalue123")
	if strings.Contains(redacted, "supersecretvalue123") {
		t.Fatalf("RedactSecrets did not remove secret: %s", redacted)
	}
}
