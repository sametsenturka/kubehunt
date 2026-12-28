package aws

import (
	"context"
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"

	kubeclient "github.com/sametsenturka/kubehunt/internal/kube/client"
)

const (
	testAccessKeyID     = "AKIAIOSFODNN7EXAMPLE"
	testSecretAccessKey = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
)

func staticTestCreds() awssdk.CredentialsProvider {
	return credentials.NewStaticCredentialsProvider(testAccessKeyID, testSecretAccessKey, "")
}

func TestTokenMinterPresignFormat(t *testing.T) {
	m := NewTokenMinter(WithTokenMinterConfig(awssdk.Config{
		Region:      "eu-north-1",
		Credentials: staticTestCreds(),
	}))
	before := time.Now()
	token, expiry, err := m.MintToken(context.Background(), kubeclient.CloudAccess{
		Region:    "eu-north-1",
		Name:      "prod-cluster",
		ClusterID: "arn:aws:eks:eu-north-1:123456789012:cluster/prod-cluster",
	})
	if err != nil {
		t.Fatalf("MintToken failed: %v", err)
	}
	if !strings.HasPrefix(token, "k8s-aws-v1.") {
		t.Fatalf("token missing prefix: %q", token)
	}
	raw := strings.TrimPrefix(token, "k8s-aws-v1.")
	if strings.ContainsAny(raw, "=+/") {
		t.Fatalf("token payload is not unpadded base64url: %q", raw)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		t.Fatalf("RawURLEncoding decode failed: %v", err)
	}
	u, err := url.Parse(string(decoded))
	if err != nil {
		t.Fatalf("presigned URL parse failed: %v", err)
	}
	if got := u.Query().Get("X-Amz-Expires"); got != "60" {
		t.Fatalf("X-Amz-Expires = %q, want 60 (url: %s)", got, u.Redacted())
	}
	signedHeaders := strings.ToLower(u.Query().Get("X-Amz-SignedHeaders"))
	if !strings.Contains(signedHeaders, "x-k8s-aws-id") {
		t.Fatalf("x-k8s-aws-id not in X-Amz-SignedHeaders (%q)", signedHeaders)
	}
	if strings.Contains(signedHeaders, "x-amz-eks-cluster-name") {
		t.Fatalf("legacy x-amz-eks-cluster-name must not replace x-k8s-aws-id (%q)", signedHeaders)
	}
	if u.Query().Get("X-Amz-Signature") == "" {
		t.Fatal("missing X-Amz-Signature")
	}
	if expiry.Before(before.Add(14*time.Minute)) || expiry.After(time.Now().Add(16*time.Minute)) {
		t.Fatalf("expiry = %v, want now+15m", expiry)
	}
}

type fakeSTSStubs struct {
	err error
}

func (f fakeSTSStubs) PresignGetCallerIdentity(ctx context.Context, params *sts.GetCallerIdentityInput, optFns ...func(*sts.PresignOptions)) (*v4.PresignedHTTPRequest, error) {
	return nil, f.err
}

func TestTokenMinterClockSkewErrorRedaction(t *testing.T) {
	// Build a fake presigner via custom presignerFn seam.
	skewErr := &smithy.GenericAPIError{
		Code:    "SignatureDoesNotMatch",
		Message: "SignatureDoesNotMatch for https://sts.eu-north-1.amazonaws.com/?X-Amz-Signature=deadbeef0123456789&Action=GetCallerIdentity",
	}
	cfg := awssdk.Config{Region: "eu-north-1", Credentials: staticTestCreds()}
	m := NewTokenMinter(WithTokenMinterConfig(cfg))
	m.presignerFn = func(c *sts.Client) stsPresigner { return fakeSTSStubs{err: skewErr} }

	_, _, err := m.MintToken(context.Background(), kubeclient.CloudAccess{Region: "eu-north-1", Name: "c1"})
	if err == nil {
		t.Fatal("expected error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "check server clock/NTP synchronization (EKS STS signing tolerance ~5m)") {
		t.Fatalf("missing NTP hint in error: %s", msg)
	}
	if strings.Contains(msg, "deadbeef") || strings.Contains(msg, "X-Amz-Signature=") || strings.Contains(msg, "Action=GetCallerIdentity") {
		t.Fatalf("error leaked signature or query string: %s", msg)
	}
}

func TestClusterNameFromAccess(t *testing.T) {
	cases := []struct {
		in   kubeclient.CloudAccess
		want string
	}{
		{kubeclient.CloudAccess{Name: "explicit"}, "explicit"},
		{kubeclient.CloudAccess{ClusterID: "arn:aws:eks:eu-north-1:123456789012:cluster/arn-cluster"}, "arn-cluster"},
		{kubeclient.CloudAccess{ClusterID: "plain"}, "plain"},
		{kubeclient.CloudAccess{}, ""},
	}
	for _, tc := range cases {
		if got := ClusterNameFromAccess(tc.in); got != tc.want {
			t.Fatalf("ClusterNameFromAccess(%+v) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
