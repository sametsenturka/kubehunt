package aws

import (
	"context"
	"errors"
	"fmt"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"

	"github.com/sametsenturka/kubehunt/internal/cloud"
)

type kmsCryptoAPI interface {
	Encrypt(ctx context.Context, params *kms.EncryptInput, optFns ...func(*kms.Options)) (*kms.EncryptOutput, error)
	Decrypt(ctx context.Context, params *kms.DecryptInput, optFns ...func(*kms.Options)) (*kms.DecryptOutput, error)
}

type kmsWrapper struct {
	client kmsCryptoAPI
	keyARN string
}

// NewKMSWrapper builds a cloud.KMSWrapper backed by AWS KMS Encrypt/Decrypt for
// envelope encryption of stored cloud secrets (requires kms:Encrypt and kms:Decrypt
// on keyARN — separate from the read-only scanner policy).
func NewKMSWrapper(cfg awssdk.Config, keyARN string) cloud.KMSWrapper {
	return newKMSWrapperWithClient(kms.NewFromConfig(cfg), keyARN)
}

func newKMSWrapperWithClient(client kmsCryptoAPI, keyARN string) cloud.KMSWrapper {
	return &kmsWrapper{client: client, keyARN: keyARN}
}

func (w *kmsWrapper) EncryptDEK(ctx context.Context, plaintext []byte, encryptionContext map[string]string) ([]byte, error) {
	if w.keyARN == "" {
		return nil, errors.New("secrets KMS key ARN is not configured")
	}
	out, err := w.client.Encrypt(ctx, &kms.EncryptInput{
		KeyId:             awssdk.String(w.keyARN),
		Plaintext:         plaintext,
		EncryptionContext: copyStringMap(encryptionContext, false),
	})
	if err != nil || out == nil || len(out.CiphertextBlob) == 0 {
		if err == nil {
			err = errors.New("KMS Encrypt returned empty ciphertext")
		}
		return nil, fmt.Errorf("kms Encrypt: %s", cloud.SanitizeError(err))
	}
	blob := make([]byte, len(out.CiphertextBlob))
	copy(blob, out.CiphertextBlob)
	return blob, nil
}

func (w *kmsWrapper) DecryptDEK(ctx context.Context, ciphertext []byte, encryptionContext map[string]string) ([]byte, error) {
	if w.keyARN == "" {
		return nil, errors.New("secrets KMS key ARN is not configured")
	}
	out, err := w.client.Decrypt(ctx, &kms.DecryptInput{
		KeyId:             awssdk.String(w.keyARN),
		CiphertextBlob:    ciphertext,
		EncryptionContext: copyStringMap(encryptionContext, false),
	})
	if err != nil || out == nil || out.Plaintext == nil {
		if err == nil {
			err = errors.New("KMS Decrypt returned empty plaintext")
		}
		return nil, fmt.Errorf("kms Decrypt: %s", cloud.SanitizeError(err))
	}
	return out.Plaintext, nil
}

var _ cloud.KMSWrapper = (*kmsWrapper)(nil)
