package aws

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	ekstypes "github.com/aws/aws-sdk-go-v2/service/eks/types"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/smithy-go"

	"github.com/sametsenturka/kubehunt/internal/cloud"
	kubeclient "github.com/sametsenturka/kubehunt/internal/kube/client"
)

func TestReadOnlyIAMPolicyJSON(t *testing.T) {
	var doc struct {
		Version   string `json:"Version"`
		Statement []struct {
			Sid      string      `json:"Sid"`
			Effect   string      `json:"Effect"`
			Action   interface{} `json:"Action"`
			Resource interface{} `json:"Resource"`
		} `json:"Statement"`
	}
	if err := json.Unmarshal([]byte(ReadOnlyIAMPolicyJSON()), &doc); err != nil {
		t.Fatalf("policy is not valid JSON: %v", err)
	}
	if len(doc.Statement) != 5 {
		t.Fatalf("expected 5 statements, got %d", len(doc.Statement))
	}
	allActions := map[string]bool{}
	writePrefixes := []string{"Create", "Delete", "Modify", "Update", "Run", "Start", "Put", "Attach", "Detach", "PassRole", "Tag", "Untag", "Authorize", "Revoke", "Associate", "Disassociate", "Enable", "Disable", "Stop", "Terminate"}
	for _, s := range doc.Statement {
		var actions []string
		switch a := s.Action.(type) {
		case string:
			actions = []string{a}
		case []interface{}:
			for _, v := range a {
				actions = append(actions, v.(string))
			}
		}
		for _, action := range actions {
			if action == "*" || strings.HasSuffix(action, ":*") {
				t.Fatalf("wildcard action %q in read-only policy", action)
			}
			verb := action
			if _, after, ok := strings.Cut(action, ":"); ok {
				verb = after
			}
			for _, wp := range writePrefixes {
				if strings.HasPrefix(verb, wp) {
					t.Fatalf("write action %q in read-only policy", action)
				}
			}
			allActions[action] = true
		}
	}
	for _, required := range []string{"eks:DescribeCluster", "eks:ListNodegroups", "iam:GetRole", "kms:DescribeKey"} {
		if !allActions[required] {
			t.Fatalf("policy missing required action %s", required)
		}
	}
}

func TestClusterRoleYAMLAndAccessEntryCommand(t *testing.T) {
	yamlText := ReadOnlyClusterRoleYAML
	resourceCount := 0
	inResourcesBlock := false
	for _, line := range strings.Split(yamlText, "\n") {
		trimmed := strings.TrimSpace(line)
		if inResourcesBlock {
			if strings.HasPrefix(trimmed, "- ") {
				var name string
				if err := json.Unmarshal([]byte(strings.TrimSpace(trimmed[2:])), &name); err != nil {
					t.Fatalf("could not parse block resource %q: %v", line, err)
				}
				if name == "secrets" {
					t.Fatal("ClusterRole must NOT grant secrets")
				}
				resourceCount++
				continue
			}
			inResourcesBlock = false
		}
		if strings.HasPrefix(trimmed, "resources:") {
			_, val, _ := strings.Cut(trimmed, ":")
			val = strings.TrimSpace(val)
			if val == "" {
				inResourcesBlock = true
				continue
			}
			var names []string
			if err := json.Unmarshal([]byte(val), &names); err != nil {
				t.Fatalf("could not parse resources line %q: %v", line, err)
			}
			resourceCount += len(names)
			for _, n := range names {
				if n == "secrets" {
					t.Fatal("ClusterRole must NOT grant secrets")
				}
			}
		}
		if strings.Contains(trimmed, "verbs:") && trimmed != `verbs: ["get", "list"]` {
			t.Fatalf("unexpected verbs line: %s", trimmed)
		}
	}
	if resourceCount != 19 {
		t.Fatalf("expected 19 kinds in kubehunt-readonly ClusterRole, got %d", resourceCount)
	}
	if !strings.Contains(yamlText, "name: kubehunt-readonly") || !strings.Contains(yamlText, "kubehunt:readers") {
		t.Fatal("missing standard names")
	}
	custom := ScannerClusterRoleYAML("team:scanners")
	if !strings.Contains(custom, "name: 'team:scanners'") {
		t.Fatalf("custom group not applied: %s", custom)
	}
	cmd := AccessEntryCommand("prod-eks", "eu-north-1", "arn:aws:iam::123456789012:role/kubehunt", "")
	for _, part := range []string{"aws eks create-access-entry", "--cluster-name prod-eks", "--region eu-north-1", "--principal-arn arn:aws:iam::123456789012:role/kubehunt", "--type STANDARD", "--kubernetes-groups kubehunt:readers"} {
		if !strings.Contains(cmd, part) {
			t.Fatalf("AccessEntryCommand missing %q: %s", part, cmd)
		}
	}
}

type fakeKMSCrypto struct {
	encryptIn *kms.EncryptInput
	decryptIn *kms.DecryptInput
	encErr    error
}

func (f *fakeKMSCrypto) Encrypt(ctx context.Context, in *kms.EncryptInput, optFns ...func(*kms.Options)) (*kms.EncryptOutput, error) {
	f.encryptIn = in
	if f.encErr != nil {
		return nil, f.encErr
	}
	// Fake reversible wrap: prefix magic + context account value.
	return &kms.EncryptOutput{CiphertextBlob: append([]byte("ENC:"), in.Plaintext...)}, nil
}

func (f *fakeKMSCrypto) Decrypt(ctx context.Context, in *kms.DecryptInput, optFns ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	f.decryptIn = in
	if f.encErr != nil {
		return nil, f.encErr
	}
	return &kms.DecryptOutput{Plaintext: append([]byte(nil), in.CiphertextBlob[4:]...)}, nil
}

func TestKMSWrapper(t *testing.T) {
	fc := &fakeKMSCrypto{}
	w := newKMSWrapperWithClient(fc, "arn:aws:kms:eu-north-1:123456789012:key/kek-1")
	ctx := context.Background()
	encCtx := map[string]string{"kubehunt:cloud_account_id": "42"}

	blob, err := w.EncryptDEK(ctx, []byte("32-byte-dek-material"), encCtx)
	if err != nil {
		t.Fatal(err)
	}
	if awssdk.ToString(fc.encryptIn.KeyId) != "arn:aws:kms:eu-north-1:123456789012:key/kek-1" || fc.encryptIn.EncryptionContext["kubehunt:cloud_account_id"] != "42" {
		t.Fatalf("Encrypt input not bound correctly: %+v", fc.encryptIn)
	}
	plain, err := w.DecryptDEK(ctx, blob, encCtx)
	if err != nil || string(plain) != "32-byte-dek-material" {
		t.Fatalf("DecryptDEK roundtrip failed: %q %v", plain, err)
	}
	fc.encErr = &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "denied https://kms.amazonaws.com/?X-Amz-Signature=supersecret123"}
	_, err = w.EncryptDEK(ctx, []byte("plaintext-dek"), encCtx)
	if err == nil || strings.Contains(err.Error(), "supersecret") || strings.Contains(err.Error(), "?X-Amz") {
		t.Fatalf("KMS error leaked query/signature: %v", err)
	}

	// Compile-time interface check already in kms.go; exercise Sealer integration.
	sealer := &cloud.Sealer{KMS: newKMSWrapperWithClient(&passthroughKMSCrypto{}, "arn:aws:kms:eu-north-1:123456789012:key/kek-1")}
	sealed, err := sealer.Wrap(ctx, 42, "aws.secretAccessKey", []byte("secret-value"))
	if err != nil || sealed.WrapMode != "kms" {
		t.Fatalf("Sealer.Wrap with KMS failed: %v", err)
	}
	out, err := sealer.Unwrap(ctx, 42, "aws.secretAccessKey", sealed)
	if err != nil || string(out) != "secret-value" {
		t.Fatalf("Sealer.Unwrap with KMS failed: %v", err)
	}
}

type passthroughKMSCrypto struct{}

func (passthroughKMSCrypto) Encrypt(ctx context.Context, in *kms.EncryptInput, optFns ...func(*kms.Options)) (*kms.EncryptOutput, error) {
	return &kms.EncryptOutput{CiphertextBlob: append([]byte(nil), in.Plaintext...)}, nil
}
func (passthroughKMSCrypto) Decrypt(ctx context.Context, in *kms.DecryptInput, optFns ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	return &kms.DecryptOutput{Plaintext: append([]byte(nil), in.CiphertextBlob...)}, nil
}

func TestBuildConfig(t *testing.T) {
	ctx := context.Background()
	if _, err := BuildConfig(ctx, kubeclient.CloudAccess{}); err == nil {
		t.Fatal("expected region required error")
	}
	cfg, err := BuildConfig(ctx, kubeclient.CloudAccess{
		Region: "eu-north-1", AccessKeyID: testAccessKeyID, SecretAccessKey: testSecretAccessKey,
		RoleARN: "arn:aws:iam::123456789012:role/ScanRole", ExternalID: "external-secret-value", RoleSessionName: "kubehunt/scan session!name",
	})
	if err != nil {
		t.Fatalf("BuildConfig failed: %v", err)
	}
	if cfg.Region != "eu-north-1" || cfg.Credentials == nil {
		t.Fatalf("cfg fields missing: %+v", cfg)
	}
	if got := sanitizeRoleSessionName("bad session/name!"); got != "bad-session-name-" || len(got) > 64 {
		t.Fatalf("sanitizeRoleSessionName = %q", got)
	}
	if got := sanitizeRoleSessionName(strings.Repeat("a", 100)); len(got) != 64 {
		t.Fatalf("session name length = %d", len(got))
	}
	// Default chain without static keys loads in-process.
	cfg2, err := BuildConfig(ctx, kubeclient.CloudAccess{Region: "eu-north-1"})
	if err != nil || cfg2.Region != "eu-north-1" {
		t.Fatalf("default chain BuildConfig: %v", err)
	}
}

type namedDiscoverEKS struct {
	eksAPI
	names []string
}

func (n *namedDiscoverEKS) ListClusters(ctx context.Context, in *eks.ListClustersInput, optFns ...func(*eks.Options)) (*eks.ListClustersOutput, error) {
	if in.NextToken != nil {
		return &eks.ListClustersOutput{Clusters: n.names[1:]}, nil
	}
	out := &eks.ListClustersOutput{Clusters: n.names}
	if len(n.names) > 1 {
		out.Clusters = n.names[:1]
		out.NextToken = strPtr("p2")
	}
	return out, nil
}

func (n *namedDiscoverEKS) DescribeCluster(ctx context.Context, in *eks.DescribeClusterInput, optFns ...func(*eks.Options)) (*eks.DescribeClusterOutput, error) {
	name := awssdk.ToString(in.Name)
	return &eks.DescribeClusterOutput{Cluster: &ekstypes.Cluster{
		Name: strPtr(name), Arn: strPtr("arn:aws:eks:eu-north-1:123456789012:cluster/" + name), Version: strPtr("1.35"), Status: ekstypes.ClusterStatusActive,
		ResourcesVpcConfig: &ekstypes.VpcConfigResponse{VpcId: strPtr("vpc-1"), EndpointPublicAccess: true},
	}}, nil
}

type regionalListFailEKS struct{ eksAPI }

func (regionalListFailEKS) ListClusters(ctx context.Context, in *eks.ListClustersInput, optFns ...func(*eks.Options)) (*eks.ListClustersOutput, error) {
	return nil, &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "denied https://eks.us-west-2.amazonaws.com/clusters?X-Amz-Signature=canary123456"}
}

func TestDiscoverOffline(t *testing.T) {
	d := NewDiscoverer(awssdk.Config{Region: "eu-north-1"})
	d.eksFactory = func(cfg awssdk.Config) eksAPI {
		switch cfg.Region {
		case "us-west-2":
			return &regionalListFailEKS{}
		default:
			return &namedDiscoverEKS{names: []string{"cluster-b", "cluster-a"}}
		}
	}
	got, warnings, err := d.Discover(context.Background(), []string{"us-west-2", "eu-north-1", "eu-north-1"})
	if err != nil {
		t.Fatalf("Discover error: %v", err)
	}
	if len(got) != 2 || got[0].Name != "cluster-a" || got[1].Name != "cluster-b" {
		t.Fatalf("discovered = %+v", got)
	}
	if got[0].Region != "eu-north-1" || !got[0].PublicAccess {
		t.Fatalf("discovered fields = %+v", got[0])
	}
	if len(warnings) != 1 || strings.Contains(warnings[0], "?") || strings.Contains(warnings[0], "canary123456") || !strings.Contains(warnings[0], "us-west-2") {
		t.Fatalf("warnings = %v", warnings)
	}
	// Empty regions defaults to base region.
	got, _, err = d.Discover(context.Background(), nil)
	if err != nil || len(got) != 2 || got[0].Region != "eu-north-1" {
		t.Fatalf("default region discovery = %+v, %v", got, err)
	}
	// Package-level Discover with cfg (eu-north-1) uses real EKS client — skip network,
	// verified via Discoverer above. Compile-time reference:
	var _ func(context.Context, []string, *awssdk.Config) ([]DiscoveredCluster, []string, error) = Discover
}

func TestPreflightOffline(t *testing.T) {
	clients, _ := newHappyClients()
	c := NewCollectorWithClients(clients)
	checks, err := c.Preflight(context.Background(), kubeclient.CloudAccess{Region: "eu-north-1", Name: "prod-eks"})
	if err != nil {
		t.Fatal(err)
	}
	if len(checks) != 3 {
		t.Fatalf("expected 3 checks, got %d", len(checks))
	}
	for _, ch := range checks {
		if !ch.OK {
			t.Fatalf("expected OK check, got %+v", ch)
		}
	}
	// Denied ListNodegroups -> OK=false with sanitized Detail and non-empty Action.
	clients.EKS.(*fakeEKS).listNodegroupsErr = &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "denied https://eks.amazonaws.com/?X-Amz-Signature=abc123"}
	checks, err = c.Preflight(context.Background(), kubeclient.CloudAccess{Region: "eu-north-1", Name: "prod-eks"})
	if err != nil {
		t.Fatal(err)
	}
	last := checks[2]
	if last.OK || last.Action == "" || strings.Contains(last.Detail, "abc123") || strings.Contains(last.Detail, "?X-Amz") {
		t.Fatalf("failed preflight check fields wrong: %+v", last)
	}
}
