package cli

import (
	"context"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/app"
	"github.com/sametsenturka/kubehunt/internal/cloud"
	awscloud "github.com/sametsenturka/kubehunt/internal/cloud/aws"
	kubeclient "github.com/sametsenturka/kubehunt/internal/kube/client"
)

// awsControlPlane adapts internal/cloud/aws discovery and preflight to
// app.CloudControlPlane for web and CLI.
type awsControlPlane struct{}

func (awsControlPlane) Discover(ctx context.Context, access kubeclient.CloudAccess, regions []string) ([]app.DiscoveredCloudCluster, []string, error) {
	cfg, err := awscloud.BuildConfig(ctx, access)
	if err != nil {
		return nil, nil, err
	}
	found, warnings, err := awscloud.NewDiscoverer(cfg).Discover(ctx, regions)
	if err != nil {
		return nil, warnings, err
	}
	out := make([]app.DiscoveredCloudCluster, 0, len(found))
	for _, c := range found {
		out = append(out, app.DiscoveredCloudCluster{
			Name: c.Name, ARN: c.ARN, Version: c.Version, Region: c.Region, Endpoint: c.Endpoint,
			Status: c.Status, VPCID: c.VPCID, PublicAccess: c.PublicAccess, PrivateAccess: c.PrivateAccess,
			PublicAccessCidrs: c.PublicAccessCidrs, Tags: c.Tags, CreatedAt: c.CreatedAt,
		})
	}
	return out, warnings, nil
}

func (awsControlPlane) Preflight(ctx context.Context, access kubeclient.CloudAccess) ([]app.CloudPreflightCheck, error) {
	cfg, err := awscloud.BuildConfig(ctx, access)
	if err != nil {
		return nil, err
	}
	checks, err := awscloud.NewCollector(cfg).Preflight(ctx, access)
	if err != nil {
		return nil, err
	}
	out := make([]app.CloudPreflightCheck, 0, len(checks))
	for _, c := range checks {
		out = append(out, app.CloudPreflightCheck{Capability: c.Capability, OK: c.OK, Detail: c.Detail, Action: c.Action})
	}
	return out, nil
}

func newAWSCloudRuntime(ctx context.Context) (map[string]app.CloudControlPlane, map[string]app.CloudCollector, kubeclient.CloudTokenMinter, error) {
	baseCfg, err := awscloud.BuildConfig(ctx, kubeclient.CloudAccess{Region: "eu-north-1"})
	if err != nil {
		return nil, nil, nil, err
	}
	return map[string]app.CloudControlPlane{"aws": awsControlPlane{}}, map[string]app.CloudCollector{"aws": awscloud.NewCollector(baseCfg)}, awscloud.NewTokenMinter(), nil
}

func newAWSKMSWrapper(ctx context.Context, keyARN string) (cloud.KMSWrapper, error) {
	region := ""
	parts := strings.Split(keyARN, ":")
	if len(parts) > 3 && parts[2] == "kms" {
		region = parts[3]
	}
	if region == "" {
		region = "eu-north-1"
	}
	cfg, err := awscloud.BuildConfig(ctx, kubeclient.CloudAccess{Region: region})
	if err != nil {
		return nil, err
	}
	return awscloud.NewKMSWrapper(cfg, keyARN), nil
}
