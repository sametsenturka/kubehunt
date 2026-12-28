package aws

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	"golang.org/x/time/rate"

	"github.com/sametsenturka/kubehunt/internal/cloud"
	kubeclient "github.com/sametsenturka/kubehunt/internal/kube/client"
)

// DiscoveredCluster is one EKS cluster found during regional discovery.
type DiscoveredCluster struct {
	Name              string            `json:"name"`
	ARN               string            `json:"arn"`
	Version           string            `json:"version"`
	Region            string            `json:"region"`
	Endpoint          string            `json:"endpoint"`
	Status            string            `json:"status"`
	VPCID             string            `json:"vpcId,omitempty"`
	PublicAccess      bool              `json:"publicAccess"`
	PrivateAccess     bool              `json:"privateAccess"`
	PublicAccessCidrs []string          `json:"publicAccessCidrs,omitempty"`
	Tags              map[string]string `json:"tags,omitempty"`
	CreatedAt         string            `json:"createdAt,omitempty"`
}

// PreflightCheck reports one read-only capability probe result.
type PreflightCheck struct {
	Capability string `json:"capability"`
	OK         bool   `json:"ok"`
	Detail     string `json:"detail"`
	Action     string `json:"action,omitempty"`
}

// Discoverer discovers EKS clusters across explicitly requested regions.
type Discoverer struct {
	baseConfig awssdk.Config
	eksFactory func(cfg awssdk.Config) eksAPI
}

// NewDiscoverer creates a Discoverer using base as the regional client template.
func NewDiscoverer(base awssdk.Config) *Discoverer {
	return &Discoverer{
		baseConfig: base,
		eksFactory: func(cfg awssdk.Config) eksAPI { return eks.NewFromConfig(cfg) },
	}
}

// Discover queries ListClusters + DescribeCluster per region. Per-region API
// failures are returned as sanitized non-fatal warnings in the second slice.
func (d *Discoverer) Discover(ctx context.Context, regions []string) ([]DiscoveredCluster, []string, error) {
	regionList := dedupSortedStrings(regions)
	if len(regionList) == 0 {
		if d.baseConfig.Region != "" {
			regionList = []string{d.baseConfig.Region}
		} else {
			regionList = []string{"eu-north-1"}
		}
	}

	var discovered []DiscoveredCluster
	var warnings []string
	limiter := rate.NewLimiter(rate.Limit(10), 20)

	for _, region := range regionList {
		if err := ctx.Err(); err != nil {
			return discovered, warnings, err
		}
		cfg := d.baseConfig
		cfg.Region = region
		eksClient := d.eksFactory(cfg)

		var names []string
		var nextToken *string
		listFailed := false
		for page := 0; page < maxListPages; page++ {
			if err := limiter.Wait(ctx); err != nil {
				warnings = append(warnings, fmt.Sprintf("region %s: %s", region, cloud.SanitizeError(err)))
				listFailed = true
				break
			}
			out, err := eksClient.ListClusters(ctx, &eks.ListClustersInput{NextToken: nextToken})
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("region %s eks:ListClusters: %s", region, formatGapReason("ListClusters failed", err)))
				listFailed = true
				break
			}
			if out == nil {
				break
			}
			names = append(names, out.Clusters...)
			nextToken = out.NextToken
			if nextToken == nil || *nextToken == "" {
				break
			}
		}
		if listFailed {
			continue
		}

		for _, name := range names {
			if err := limiter.Wait(ctx); err != nil {
				warnings = append(warnings, fmt.Sprintf("region %s: %s", region, cloud.SanitizeError(err)))
				break
			}
			out, err := eksClient.DescribeCluster(ctx, &eks.DescribeClusterInput{Name: awssdk.String(name)})
			if err != nil || out == nil || out.Cluster == nil {
				if err == nil {
					err = errors.New("empty DescribeCluster response")
				}
				warnings = append(warnings, fmt.Sprintf("region %s cluster %s: %s", region, name, cloud.SanitizeError(err)))
				continue
			}
			c := out.Cluster
			item := DiscoveredCluster{
				Name:      awssdk.ToString(c.Name),
				ARN:       awssdk.ToString(c.Arn),
				Version:   awssdk.ToString(c.Version),
				Region:    region,
				Endpoint:  awssdk.ToString(c.Endpoint),
				Status:    string(c.Status),
				Tags:      copyStringMap(c.Tags, true),
				CreatedAt: formatOrEmpty(c.CreatedAt),
			}
			if item.Name == "" {
				item.Name = name
			}
			if c.ResourcesVpcConfig != nil {
				item.VPCID = awssdk.ToString(c.ResourcesVpcConfig.VpcId)
				item.PublicAccess = c.ResourcesVpcConfig.EndpointPublicAccess
				item.PrivateAccess = c.ResourcesVpcConfig.EndpointPrivateAccess
				item.PublicAccessCidrs = sortedCopyStrings(c.ResourcesVpcConfig.PublicAccessCidrs)
			}
			discovered = append(discovered, item)
		}
	}

	sort.Slice(discovered, func(i, j int) bool {
		if discovered[i].Region != discovered[j].Region {
			return discovered[i].Region < discovered[j].Region
		}
		return discovered[i].Name < discovered[j].Name
	})
	sort.Strings(warnings)
	return discovered, warnings, nil
}

// Discover is a package-level convenience wrapper around NewDiscoverer.
func Discover(ctx context.Context, regions []string, cfg *awssdk.Config) ([]DiscoveredCluster, []string, error) {
	base := awssdk.Config{}
	if cfg != nil {
		base = *cfg
	} else {
		loaded, err := config.LoadDefaultConfig(ctx)
		if err != nil {
			return nil, nil, errors.New(cloud.SanitizeError(err))
		}
		base = loaded
	}
	return NewDiscoverer(base).Discover(ctx, regions)
}

// Preflight probes read-only STS and EKS calls (never SelfSubjectAccessReview or writes).
func (c *Collector) Preflight(ctx context.Context, spec kubeclient.CloudAccess) ([]PreflightCheck, error) {
	if strings.TrimSpace(spec.Region) == "" {
		return nil, errors.New("aws region is required for preflight")
	}
	clients, err := c.clientsFor(ctx, spec)
	if err != nil {
		return nil, err
	}
	var checks []PreflightCheck

	stsCheck := PreflightCheck{
		Capability: "sts:GetCallerIdentity",
		Action:     "Verify the configured credentials, role ARN and external ID allow regional STS GetCallerIdentity.",
	}
	accountID, err := callerAccountID(ctx, clients.STS)
	if err != nil {
		stsCheck.Detail = cloud.SanitizeError(err)
	} else {
		stsCheck.OK = true
		stsCheck.Detail = "authenticated to AWS account " + accountID
		stsCheck.Action = ""
	}
	checks = append(checks, stsCheck)

	clusterName := ClusterNameFromAccess(spec)
	eksClient := clients.EKS
	descCheck := PreflightCheck{
		Capability: "eks:DescribeCluster",
		Action:     "Grant eks:DescribeCluster on the cluster ARN and verify cluster name and region.",
	}
	if clusterName == "" {
		// Account-level preflight (no cluster chosen yet): probe regional ListClusters
		// instead so IAM discovery permission is honestly verified.
		descCheck.Capability = "eks:ListClusters"
		descCheck.Action = "Grant eks:ListClusters so clusters can be discovered in this region."
		if _, lerr := eksClient.ListClusters(ctx, &eks.ListClustersInput{MaxResults: awssdk.Int32(10)}); lerr != nil {
			descCheck.Detail = cloud.SanitizeText(cloud.SanitizeError(lerr))
		} else {
			descCheck.OK = true
			descCheck.Detail = "cluster listing permitted in region " + spec.Region
			descCheck.Action = ""
		}
		checks = append(checks, descCheck)
		return checks, nil
	}
	if out, derr := eksClient.DescribeCluster(ctx, &eks.DescribeClusterInput{Name: awssdk.String(clusterName)}); derr != nil {
		descCheck.Detail = cloud.SanitizeText(cloud.SanitizeError(derr))
	} else if out != nil && out.Cluster != nil {
		descCheck.OK = true
		descCheck.Detail = fmt.Sprintf("cluster %s status %s kubernetes %s", clusterName, string(out.Cluster.Status), awssdk.ToString(out.Cluster.Version))
		descCheck.Action = ""
	}
	checks = append(checks, descCheck)

	ngCheck := PreflightCheck{
		Capability: "eks:ListNodegroups",
		Action:     "Grant eks:ListNodegroups on the cluster ARN so node group metadata and IMDS posture are assessed.",
	}
	if clusterName == "" {
		ngCheck.Detail = "cluster name is empty"
	} else if out, nerr := eksClient.ListNodegroups(ctx, &eks.ListNodegroupsInput{
		ClusterName: awssdk.String(clusterName),
		MaxResults:  awssdk.Int32(1),
	}); nerr != nil {
		ngCheck.Detail = cloud.SanitizeText(cloud.SanitizeError(nerr))
	} else {
		ngCheck.OK = true
		count := 0
		if out != nil {
			count = len(out.Nodegroups)
		}
		ngCheck.Detail = fmt.Sprintf("node group listing permitted (sample returned %d)", count)
		ngCheck.Action = ""
	}
	checks = append(checks, ngCheck)

	return checks, nil
}

// Preflight is a package-level helper that builds clients from spec (or optional cfg).
func Preflight(ctx context.Context, spec kubeclient.CloudAccess, cfgs ...awssdk.Config) ([]PreflightCheck, error) {
	var cfg awssdk.Config
	if len(cfgs) > 0 {
		cfg = cfgs[0]
	} else {
		built, err := BuildConfig(ctx, spec)
		if err != nil {
			return nil, err
		}
		cfg = built
	}
	collector := NewCollector(cfg)
	if spec.RoleARN == "" && spec.AccessKeyID == "" {
		collector.factory = func(ctx context.Context, s kubeclient.CloudAccess, base awssdk.Config) (*Clients, error) {
			b := base
			b.Region = s.Region
			return ClientsFromConfig(b, s.Region), nil
		}
	}
	return collector.Preflight(ctx, spec)
}
