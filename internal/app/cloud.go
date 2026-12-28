package app

import (
	"context"

	kubeclient "github.com/sametsenturka/kubehunt/internal/kube/client"
)

// DiscoveredCloudCluster is a provider-neutral summary of a cluster found on a
// cloud account. Provider adapters convert SDK responses into this struct.
type DiscoveredCloudCluster struct {
	Name              string
	ARN               string
	Version           string
	Region            string
	Endpoint          string
	Status            string
	VPCID             string
	PublicAccess      bool
	PrivateAccess     bool
	PublicAccessCidrs []string
	Tags              map[string]string
	CreatedAt         string
}

// CloudPreflightCheck reports one non-destructive capability check result.
type CloudPreflightCheck struct {
	Capability string `json:"capability"`
	OK         bool   `json:"ok"`
	Detail     string `json:"detail,omitempty"`
	Action     string `json:"action,omitempty"`
}

// CloudControlPlane performs provider-specific discovery and preflight checks
// without touching Kubernetes objects. CloudCollectors handles scan-time state.
type CloudControlPlane interface {
	Discover(ctx context.Context, access kubeclient.CloudAccess, regions []string) ([]DiscoveredCloudCluster, []string, error)
	Preflight(ctx context.Context, access kubeclient.CloudAccess) ([]CloudPreflightCheck, error)
}
