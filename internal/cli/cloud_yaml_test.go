package cli

import (
	"strings"
	"testing"

	"github.com/sametsenturka/kubehunt/internal/app"
)

func TestCloudYAMLConfigParsing(t *testing.T) {
	yamlDoc := []byte(`cloudAccounts:
  - name: aws-demo
    provider: aws
    accountId: "123456789012"
    roleArn: arn:aws:iam::123456789012:role/KubeHuntReadOnly
    externalId: env:KUBEHUNT_EXT_ID
    regions: [eu-north-1]
clusters:
  - name: aws/goat
    cloudAccount: aws-demo
    cloudCluster: goat-eks
  - name: local
    context: kind-local
`)
	clusters, err := parseClusters(yamlDoc, app.ScanOptions{})
	if err != nil || len(clusters) != 2 {
		t.Fatalf("parseClusters = %+v, %v", clusters, err)
	}
	cloudCluster := clusters[0]
	if cloudCluster.Scan.Cloud == nil {
		t.Fatal("Scan.Cloud is nil for cloudAccount cluster")
	}
	spec := cloudCluster.Scan.Cloud
	if spec.Provider != "aws" || spec.Name != "goat-eks" || spec.Region != "eu-north-1" || spec.RoleARN == "" || spec.ExternalIDRef != "env:KUBEHUNT_EXT_ID" || spec.Parameters["accountId"] != "123456789012" {
		t.Fatalf("unexpected CloudScanSpec: %+v", spec)
	}
	if spec.ClusterID != "" && spec.ClusterID != "goat-eks" {
		t.Fatalf("unexpected ClusterID: %s", spec.ClusterID)
	}
	if clusters[1].Scan.Cloud != nil || clusters[1].Scan.Context != "kind-local" {
		t.Fatalf("kubeconfig cluster changed: %+v", clusters[1].Scan)
	}
	accounts, err := parseCloudAccountsYAML(yamlDoc)
	if err != nil || len(accounts) != 1 || accounts[0].ManagedBy != "yaml" || accounts[0].ScopeID != "123456789012" {
		t.Fatalf("parseCloudAccountsYAML = %+v, %v", accounts, err)
	}

	badDocs := []string{
		`cloudAccounts: [{name: a, provider: aws}]
clusters: [{name: x, cloudAccount: a, kubeconfig: /tmp/k}]`,
		`clusters: [{name: x, cloudAccount: missing, cloudCluster: c}]`,
		`cloudAccounts: [{name: a, provider: aws}]
clusters: [{name: x, cloudAccount: a, cloudCluster: c, allowExecCredential: true}]`,
		`cloudAccounts: [{name: a, provider: aws, secretAccessKey: plainsecretvalue}]`,
		`clusters: [{name: x, cloudAccount: a, cloudCluster: c}]`,
	}
	for _, doc := range badDocs {
		if _, err := parseClusters([]byte(doc), app.ScanOptions{}); err == nil {
			t.Fatalf("bad YAML accepted: %s", doc)
		}
		if _, err := parseCloudAccountsYAML([]byte(doc)); err == nil && strings.Contains(doc, "plainsecretvalue") {
			t.Fatalf("plaintext secret YAML accepted: %s", doc)
		}
	}
}
