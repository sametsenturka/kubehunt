package aws

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	ekstypes "github.com/aws/aws-sdk-go-v2/service/eks/types"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmsTypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"golang.org/x/time/rate"

	"github.com/sametsenturka/kubehunt/internal/cloud"
	"github.com/sametsenturka/kubehunt/internal/domain"
	kubeclient "github.com/sametsenturka/kubehunt/internal/kube/client"
)

const maxConcurrentPerItem = 5

var (
	eksRateLimit = rate.Limit(10)
	eksRateBurst = 20
	ec2RateLimit = rate.Limit(20)
	ec2RateBurst = 40
)

// Collector collects a normalized domain.CloudState for Amazon EKS.
// Implements app.CloudCollector and app.CloudPreparer without importing internal/app.
type Collector struct {
	baseConfig awssdk.Config
	factory    ClientFactory
}

// NewCollector constructs a Collector using cfg as the base AWS SDK config for
// scans (spec.Region overrides cfg.Region per scan; spec RoleARN/static keys are
// honored via BuildConfig when set).
func NewCollector(cfg awssdk.Config) *Collector {
	return &Collector{baseConfig: cfg, factory: defaultClientFactory}
}

// NewCollectorWithFactory constructs a Collector with a custom ClientFactory
// (useful for tests and custom credential wiring).
func NewCollectorWithFactory(factory ClientFactory) *Collector {
	if factory == nil {
		factory = defaultClientFactory
	}
	return &Collector{factory: factory}
}

// NewCollectorWithClients constructs a Collector that always uses prebuilt clients
// (for tests and offline use).
func NewCollectorWithClients(clients *Clients) *Collector {
	return NewCollectorWithFactory(func(context.Context, kubeclient.CloudAccess, awssdk.Config) (*Clients, error) {
		return clients, nil
	})
}

func (c *Collector) clientsFor(ctx context.Context, spec kubeclient.CloudAccess) (*Clients, error) {
	factory := c.factory
	if factory == nil {
		factory = defaultClientFactory
	}
	clients, err := factory(ctx, spec, c.baseConfig)
	if err != nil {
		return nil, errors.New(cloud.SanitizeError(err))
	}
	if clients == nil {
		return nil, errors.New("aws client factory returned nil clients")
	}
	return clients, nil
}

// CallerAccountID resolves the AWS account ID of the collector's base credentials.
func (c *Collector) CallerAccountID(ctx context.Context) (string, error) {
	clients, err := c.clientsFor(ctx, kubeclient.CloudAccess{Region: c.baseConfig.Region})
	if err != nil {
		return "", err
	}
	return callerAccountID(ctx, clients.STS)
}

func callerAccountID(ctx context.Context, stsClient stsAPI) (string, error) {
	if stsClient == nil {
		return "", errors.New("STS client is not configured")
	}
	out, err := stsClient.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return "", errors.New(cloud.SanitizeError(err))
	}
	if out == nil || out.Account == nil || *out.Account == "" {
		return "", errors.New("STS GetCallerIdentity returned empty account ID")
	}
	return awssdk.ToString(out.Account), nil
}

// PrepareCloud resolves the authoritative EKS endpoint and cluster CA PEM bytes.
// Implements app.CloudPreparer.
func (c *Collector) PrepareCloud(ctx context.Context, spec kubeclient.CloudAccess) (endpoint string, caCertData []byte, err error) {
	if strings.TrimSpace(spec.Region) == "" {
		return "", nil, errors.New("aws region is required to prepare EKS endpoint")
	}
	clusterName := ClusterNameFromAccess(spec)
	if clusterName == "" {
		return "", nil, errors.New("EKS cluster name is required to prepare endpoint")
	}
	clients, err := c.clientsFor(ctx, spec)
	if err != nil {
		return "", nil, err
	}

	accountID := ""
	callerID, idErr := callerAccountID(ctx, clients.STS)
	if idErr == nil {
		accountID = callerID
	}
	expectedAccount := ""
	if spec.Parameters != nil {
		expectedAccount = strings.TrimSpace(spec.Parameters["accountId"])
	}
	if expectedAccount != "" {
		if accountID == "" {
			return "", nil, fmt.Errorf("cannot verify EKS cluster account %s: %s", expectedAccount, cloud.SanitizeError(idErr))
		}
		if accountID != expectedAccount {
			return "", nil, fmt.Errorf("EKS cluster account mismatch: caller account %s does not match expected account %s", accountID, expectedAccount)
		}
	}

	out, err := clients.EKS.DescribeCluster(ctx, &eks.DescribeClusterInput{Name: awssdk.String(clusterName)})
	if err != nil {
		return "", nil, fmt.Errorf("eks:DescribeCluster: %s", cloud.SanitizeError(err))
	}
	if out == nil || out.Cluster == nil {
		return "", nil, errors.New("eks:DescribeCluster returned no cluster")
	}
	cluster := out.Cluster
	endpoint = awssdk.ToString(cluster.Endpoint)
	if endpoint == "" {
		return "", nil, fmt.Errorf("eks:DescribeCluster returned empty endpoint for cluster %s", clusterName)
	}
	if cluster.CertificateAuthority == nil || strings.TrimSpace(awssdk.ToString(cluster.CertificateAuthority.Data)) == "" {
		return "", nil, fmt.Errorf("eks:DescribeCluster returned no certificate authority data for cluster %s", clusterName)
	}
	caCertData, err = base64.StdEncoding.DecodeString(strings.TrimSpace(awssdk.ToString(cluster.CertificateAuthority.Data)))
	if err != nil || len(caCertData) == 0 {
		return "", nil, fmt.Errorf("eks:DescribeCluster certificate authority data is not valid base64 for cluster %s", clusterName)
	}
	return endpoint, caCertData, nil
}

type gapSet struct {
	mu   sync.Mutex
	gaps map[domain.ResourceKind]domain.CloudCollectionGap
}

func newGapSet() *gapSet {
	return &gapSet{gaps: make(map[domain.ResourceKind]domain.CloudCollectionGap)}
}

func (g *gapSet) add(kind domain.ResourceKind, reason string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, exists := g.gaps[kind]; exists {
		return
	}
	g.gaps[kind] = blockingGap(kind, reason)
}

func (g *gapSet) list() []domain.CloudCollectionGap {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.gaps) == 0 {
		return nil
	}
	keys := make([]string, 0, len(g.gaps))
	for k := range g.gaps {
		keys = append(keys, string(k))
	}
	sort.Strings(keys)
	out := make([]domain.CloudCollectionGap, 0, len(keys))
	for _, k := range keys {
		out = append(out, g.gaps[domain.ResourceKind(k)])
	}
	return out
}

// Collect gathers EKS cluster, nodegroup, addon, KMS, network, and identity facts.
// Individual family failures append blocking Gaps (never fake passes) and return
// (state, nil); only unusable config or DescribeCluster failure returns non-nil err.
func (c *Collector) Collect(ctx context.Context, spec kubeclient.CloudAccess) (domain.CloudState, error) {
	state := domain.CloudState{
		Provider:   "aws",
		Platform:   "eks",
		Region:     spec.Region,
		Parameters: copyStringMap(spec.Parameters, false),
	}
	if strings.TrimSpace(spec.Region) == "" {
		return state, errors.New("aws region is required for EKS collection")
	}
	clusterName := ClusterNameFromAccess(spec)
	if clusterName == "" {
		return state, errors.New("EKS cluster name is required for collection")
	}
	clients, err := c.clientsFor(ctx, spec)
	if err != nil {
		state.Gaps = append(state.Gaps, blockingGap(domain.KindEKSClusterSpec, formatGapReason("eks client init failed", err)))
		return state, err
	}
	eksLimiter := rate.NewLimiter(eksRateLimit, eksRateBurst)
	ec2Limiter := rate.NewLimiter(ec2RateLimit, ec2RateBurst)
	gaps := newGapSet()

	out, err := clients.EKS.DescribeCluster(ctx, &eks.DescribeClusterInput{Name: awssdk.String(clusterName)})
	if err != nil || out == nil || out.Cluster == nil {
		if err == nil {
			err = errors.New("DescribeCluster returned empty response")
		}
		gaps.add(domain.KindEKSClusterSpec, formatGapReason("eks:DescribeCluster failed", err))
		state.Gaps = gaps.list()
		return state, fmt.Errorf("eks:DescribeCluster: %s", cloud.SanitizeError(err))
	}
	cluster := out.Cluster

	accountID := ""
	if id, idErr := callerAccountID(ctx, clients.STS); idErr == nil {
		accountID = id
	} else if arnParts := strings.Split(awssdk.ToString(cluster.Arn), ":"); len(arnParts) > 4 && accountIDFromARNSegment(arnParts[4]) {
		accountID = arnParts[4]
	}

	state.NativeID = awssdk.ToString(cluster.Arn)
	if state.NativeID == "" {
		state.NativeID = spec.ClusterID
	}
	state.DisplayName = awssdk.ToString(cluster.Name)
	if state.DisplayName == "" {
		state.DisplayName = clusterName
	}
	state.ScopeID = accountID
	state.CreatedAt = formatOrEmpty(cluster.CreatedAt)

	eksCtx := buildEKSContext(cluster)
	state.EKS = eksCtx

	c.collectKMS(ctx, clients.KMS, eksCtx, gaps)
	ltSGIDs := c.collectNodeGroups(ctx, clients, clusterName, eksLimiter, eksCtx, gaps)
	c.collectAddons(ctx, clients.EKS, clusterName, eksCtx.KubernetesVersion, eksLimiter, eksCtx, gaps)
	c.collectClusterVersions(ctx, clients.EKS, eksLimiter, eksCtx, gaps)
	eksCtx.FargateProfiles = c.listFargateProfiles(ctx, clients.EKS, clusterName, eksLimiter)

	identity := &domain.CloudIdentityContext{}
	state.Identity = identity
	c.collectIdentity(ctx, clients, clusterName, spec.ReferencedRoleARNs, eksLimiter, identity, gaps)

	network := &domain.CloudNetworkContext{}
	state.Network = network
	c.collectNetwork(ctx, clients, spec, cluster, ltSGIDs, accountID, network, ec2Limiter, gaps)

	guardDutyEnabled := false
	for _, addon := range eksCtx.Addons {
		if addon.Name == "aws-guardduty-agent" {
			guardDutyEnabled = true
			break
		}
	}
	state.External = append(state.External, domain.ExternalPostureSource{
		Source:  "aws-guardduty-eks-addon",
		Enabled: guardDutyEnabled,
	})

	state.Gaps = gaps.list()
	return state, nil
}

func accountIDFromARNSegment(s string) bool {
	if len(s) != 12 {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func buildEKSContext(cluster *ekstypes.Cluster) *domain.EKSContext {
	eksCtx := &domain.EKSContext{
		Status:            string(cluster.Status),
		KubernetesVersion: awssdk.ToString(cluster.Version),
		PlatformVersion:   awssdk.ToString(cluster.PlatformVersion),
		PublicAccessCidrs: []string{},
		Tags:              copyStringMap(cluster.Tags, true),
		Logs: map[string]bool{
			"api":               false,
			"audit":             false,
			"authenticator":     false,
			"controllerManager": false,
			"scheduler":         false,
		},
	}
	if cluster.ResourcesVpcConfig != nil {
		vpc := cluster.ResourcesVpcConfig
		eksCtx.EndpointPublicAccess = vpc.EndpointPublicAccess
		eksCtx.EndpointPrivateAccess = vpc.EndpointPrivateAccess
		if len(vpc.PublicAccessCidrs) > 0 {
			eksCtx.PublicAccessCidrs = sortedCopyStrings(vpc.PublicAccessCidrs)
		}
		eksCtx.VPCID = awssdk.ToString(vpc.VpcId)
		eksCtx.SubnetIDs = copyStrings(vpc.SubnetIds)
		eksCtx.ClusterSecurityGroupID = awssdk.ToString(vpc.ClusterSecurityGroupId)
		sgSet := map[string]struct{}{}
		for _, id := range vpc.SecurityGroupIds {
			if id != "" {
				sgSet[id] = struct{}{}
			}
		}
		if eksCtx.ClusterSecurityGroupID != "" {
			sgSet[eksCtx.ClusterSecurityGroupID] = struct{}{}
		}
		for id := range sgSet {
			eksCtx.SecurityGroupIDs = append(eksCtx.SecurityGroupIDs, id)
		}
		sort.Strings(eksCtx.SecurityGroupIDs)
	}

	for _, enc := range cluster.EncryptionConfig {
		if enc.Provider != nil && enc.Provider.KeyArn != nil && *enc.Provider.KeyArn != "" {
			eksCtx.EncryptionKeyARNs = append(eksCtx.EncryptionKeyARNs, *enc.Provider.KeyArn)
		}
	}
	eksCtx.EncryptionKeyARNs = dedupSortedStrings(eksCtx.EncryptionKeyARNs)

	if cluster.Logging != nil {
		for _, logSetup := range cluster.Logging.ClusterLogging {
			if !awssdk.ToBool(logSetup.Enabled) {
				continue
			}
			for _, lt := range logSetup.Types {
				eksCtx.Logs[string(lt)] = true
			}
		}
	}

	// AWS pre-access-entry clusters default to CONFIG_MAP when AccessConfig or
	// AuthenticationMode is omitted in DescribeCluster responses.
	eksCtx.AuthenticationMode = "CONFIG_MAP"
	if cluster.AccessConfig != nil {
		if mode := string(cluster.AccessConfig.AuthenticationMode); mode != "" {
			eksCtx.AuthenticationMode = mode
		}
		eksCtx.BootstrapCreatorAdmin = awssdk.ToBool(cluster.AccessConfig.BootstrapClusterCreatorAdminPermissions)
	}
	if cluster.Identity != nil && cluster.Identity.Oidc != nil {
		eksCtx.OIDCIssuer = awssdk.ToString(cluster.Identity.Oidc.Issuer)
	}
	if cluster.KubernetesNetworkConfig != nil {
		eksCtx.IPFamily = strings.ToLower(string(cluster.KubernetesNetworkConfig.IpFamily))
	}
	if cluster.ComputeConfig != nil {
		eksCtx.AutoMode = awssdk.ToBool(cluster.ComputeConfig.Enabled)
	}
	if cluster.UpgradePolicy != nil {
		eksCtx.SupportType = string(cluster.UpgradePolicy.SupportType)
	}
	return eksCtx
}

func (c *Collector) collectKMS(ctx context.Context, kmsClient kmsAPI, eksCtx *domain.EKSContext, gaps *gapSet) {
	if kmsClient == nil {
		if len(eksCtx.EncryptionKeyARNs) > 0 {
			gaps.add(domain.KindKMSKeys, "kms client not configured")
		}
		return
	}
	for _, keyARN := range eksCtx.EncryptionKeyARNs {
		out, err := kmsClient.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: awssdk.String(keyARN)})
		if err != nil || out == nil || out.KeyMetadata == nil {
			if err == nil {
				err = errors.New("DescribeKey returned empty metadata")
			}
			gaps.add(domain.KindKMSKeys, formatGapReason("kms:DescribeKey failed", err))
			continue
		}
		meta := out.KeyMetadata
		resolvedARN := awssdk.ToString(meta.Arn)
		if resolvedARN == "" {
			resolvedARN = keyARN
		}
		key := domain.CloudKMSKey{
			KeyARN:     resolvedARN,
			KeyManager: string(meta.KeyManager),
			KeyState:   string(meta.KeyState),
			KeySpec:    string(meta.KeySpec),
			KeyUsage:   string(meta.KeyUsage),
			KeyID:      awssdk.ToString(meta.KeyId),
		}
		isSymmetricCustomerEncrypt := meta.KeyManager == kmsTypes.KeyManagerTypeCustomer &&
			meta.KeySpec == kmsTypes.KeySpecSymmetricDefault &&
			meta.KeyUsage == kmsTypes.KeyUsageTypeEncryptDecrypt
		if isSymmetricCustomerEncrypt {
			rotOut, rotErr := kmsClient.GetKeyRotationStatus(ctx, &kms.GetKeyRotationStatusInput{KeyId: awssdk.String(keyARN)})
			switch {
			case rotErr == nil && rotOut != nil:
				enabled := rotOut.KeyRotationEnabled
				key.RotationEnabled = &enabled
				key.RotationObserved = true
			case isAPIErrorCode(rotErr, "UnsupportedOperationException"):
				// Unsupported key rotation operation: skip rotation without faking enabled.
				key.RotationObserved = false
			default:
				gaps.add(domain.KindKMSKeys, formatGapReason("kms:GetKeyRotationStatus failed", rotErr))
				key.RotationObserved = false
			}
		} else {
			// Non-symmetric / non-customer keys: rules filter by KeyManager/KeySpec/KeyUsage.
			key.RotationObserved = true
		}
		eksCtx.KMSKeys = append(eksCtx.KMSKeys, key)
	}
	sort.Slice(eksCtx.KMSKeys, func(i, j int) bool { return eksCtx.KMSKeys[i].KeyARN < eksCtx.KMSKeys[j].KeyARN })
}

func (c *Collector) collectNodeGroups(ctx context.Context, clients *Clients, clusterName string, limiter *rate.Limiter, eksCtx *domain.EKSContext, gaps *gapSet) []string {
	var names []string
	var nextToken *string
	for page := 0; page < maxListPages; page++ {
		if err := limiter.Wait(ctx); err != nil {
			gaps.add(domain.KindEKSNodegroups, formatGapReason("eks:ListNodegroups canceled", err))
			return nil
		}
		out, err := clients.EKS.ListNodegroups(ctx, &eks.ListNodegroupsInput{
			ClusterName: awssdk.String(clusterName),
			NextToken:   nextToken,
		})
		if err != nil {
			gaps.add(domain.KindEKSNodegroups, formatGapReason("eks:ListNodegroups failed", err))
			return nil
		}
		if out == nil {
			break
		}
		names = append(names, out.Nodegroups...)
		nextToken = out.NextToken
		if nextToken == nil || *nextToken == "" {
			break
		}
	}

	results := make([]domain.EKSNodeGroup, len(names))
	sem := make(chan struct{}, maxConcurrentPerItem)
	var wg sync.WaitGroup
	ltSGsMu := sync.Mutex{}
	ltSGIDs := map[string]struct{}{}

	for i, name := range names {
		wg.Add(1)
		go func(idx int, ngName string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			if err := limiter.Wait(ctx); err != nil {
				gaps.add(domain.KindEKSNodegroups, formatGapReason("eks:DescribeNodegroup canceled", err))
				return
			}
			out, err := clients.EKS.DescribeNodegroup(ctx, &eks.DescribeNodegroupInput{
				ClusterName:   awssdk.String(clusterName),
				NodegroupName: awssdk.String(ngName),
			})
			if err != nil || out == nil || out.Nodegroup == nil {
				if err == nil {
					err = errors.New("DescribeNodegroup returned empty nodegroup")
				}
				gaps.add(domain.KindEKSNodegroups, formatGapReason("eks:DescribeNodegroup failed", err))
				return
			}
			ng := out.Nodegroup
			item := domain.EKSNodeGroup{
				Name:          awssdk.ToString(ng.NodegroupName),
				ARN:           awssdk.ToString(ng.NodegroupArn),
				Version:       awssdk.ToString(ng.Version),
				AmiType:       string(ng.AmiType),
				Status:        string(ng.Status),
				CapacityType:  string(ng.CapacityType),
				InstanceTypes: copyStrings(ng.InstanceTypes),
				Labels:        copyStringMap(ng.Labels, false),
			}
			if item.Name == "" {
				item.Name = ngName
			}
			if ng.LaunchTemplate != nil {
				item.LaunchTemplateID = awssdk.ToString(ng.LaunchTemplate.Id)
				if item.LaunchTemplateID == "" {
					item.LaunchTemplateID = awssdk.ToString(ng.LaunchTemplate.Name)
				}
				item.LaunchTemplateVersion = awssdk.ToString(ng.LaunchTemplate.Version)
			}
			if clients.EC2 != nil && ng.LaunchTemplate != nil && (ng.LaunchTemplate.Id != nil || ng.LaunchTemplate.Name != nil) {
				data, ltErr := fetchLaunchTemplateData(ctx, clients.EC2, ng.LaunchTemplate)
				if ltErr != nil {
					gaps.add(domain.KindEC2LaunchTemplates, formatGapReason("ec2:DescribeLaunchTemplateVersions failed", ltErr))
				} else if data != nil {
					item.IMDSObserved = true
					if data.MetadataOptions != nil {
						item.IMDSTokens = string(data.MetadataOptions.HttpTokens)
						item.IMDSHopLimit = int(awssdk.ToInt32(data.MetadataOptions.HttpPutResponseHopLimit))
					}
					ltSGsMu.Lock()
					for _, sgID := range data.SecurityGroupIds {
						if sgID != "" {
							ltSGIDs[sgID] = struct{}{}
						}
					}
					ltSGsMu.Unlock()
				}
			}
			results[idx] = item
		}(i, name)
	}
	wg.Wait()

	for _, r := range results {
		if r.Name != "" {
			eksCtx.NodeGroups = append(eksCtx.NodeGroups, r)
		}
	}
	sort.Slice(eksCtx.NodeGroups, func(i, j int) bool { return eksCtx.NodeGroups[i].Name < eksCtx.NodeGroups[j].Name })
	return ltIDsFromSet(ltSGIDs)
}

func ltIDsFromSet(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (c *Collector) collectAddons(ctx context.Context, eksClient eksAPI, clusterName, clusterVersion string, limiter *rate.Limiter, eksCtx *domain.EKSContext, gaps *gapSet) {
	var names []string
	var nextToken *string
	for page := 0; page < maxListPages; page++ {
		if err := limiter.Wait(ctx); err != nil {
			gaps.add(domain.KindEKSAddons, formatGapReason("eks:ListAddons canceled", err))
			return
		}
		out, err := eksClient.ListAddons(ctx, &eks.ListAddonsInput{
			ClusterName: awssdk.String(clusterName),
			NextToken:   nextToken,
		})
		if err != nil {
			gaps.add(domain.KindEKSAddons, formatGapReason("eks:ListAddons failed", err))
			return
		}
		if out == nil {
			break
		}
		names = append(names, out.Addons...)
		nextToken = out.NextToken
		if nextToken == nil || *nextToken == "" {
			break
		}
	}

	results := make([]domain.EKSAddon, len(names))
	sem := make(chan struct{}, maxConcurrentPerItem)
	var wg sync.WaitGroup
	for i, addonName := range names {
		wg.Add(1)
		go func(idx int, name string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if err := limiter.Wait(ctx); err != nil {
				gaps.add(domain.KindEKSAddons, formatGapReason("eks:DescribeAddon canceled", err))
				return
			}
			out, err := eksClient.DescribeAddon(ctx, &eks.DescribeAddonInput{
				ClusterName: awssdk.String(clusterName),
				AddonName:   awssdk.String(name),
			})
			if err != nil || out == nil || out.Addon == nil {
				if err == nil {
					err = errors.New("DescribeAddon returned empty addon")
				}
				gaps.add(domain.KindEKSAddons, formatGapReason("eks:DescribeAddon failed", err))
				return
			}
			addon := out.Addon
			addonNameResolved := awssdk.ToString(addon.AddonName)
			if addonNameResolved == "" {
				addonNameResolved = name
			}
			item := domain.EKSAddon{
				Name:    addonNameResolved,
				Version: awssdk.ToString(addon.AddonVersion),
				Status:  string(addon.Status),
			}
			item.DefaultVersion = defaultAddonVersion(ctx, eksClient, name, clusterVersion, limiter)
			results[idx] = item
		}(i, addonName)
	}
	wg.Wait()
	for _, item := range results {
		if item.Name != "" {
			eksCtx.Addons = append(eksCtx.Addons, item)
		}
	}
	sort.Slice(eksCtx.Addons, func(i, j int) bool { return eksCtx.Addons[i].Name < eksCtx.Addons[j].Name })
}

func defaultAddonVersion(ctx context.Context, eksClient eksAPI, addonName, clusterVersion string, limiter *rate.Limiter) string {
	var versions []ekstypes.AddonVersionInfo
	var nextToken *string
	for page := 0; page < 20; page++ {
		if err := limiter.Wait(ctx); err != nil {
			return ""
		}
		in := &eks.DescribeAddonVersionsInput{AddonName: awssdk.String(addonName), NextToken: nextToken}
		if clusterVersion != "" {
			in.KubernetesVersion = awssdk.String(clusterVersion)
		}
		out, err := eksClient.DescribeAddonVersions(ctx, in)
		if err != nil || out == nil {
			return ""
		}
		for _, info := range out.Addons {
			if awssdk.ToString(info.AddonName) == addonName || awssdk.ToString(info.AddonName) == "" {
				versions = append(versions, info.AddonVersions...)
			}
		}
		nextToken = out.NextToken
		if nextToken == nil || *nextToken == "" {
			break
		}
	}
	// Prefer defaultVersion == true matching the cluster version.
	for _, av := range versions {
		for _, compat := range av.Compatibilities {
			if compat.DefaultVersion {
				cv := awssdk.ToString(compat.ClusterVersion)
				if clusterVersion == "" || cv == "" || cv == clusterVersion {
					return awssdk.ToString(av.AddonVersion)
				}
			}
		}
	}
	// Second pass: any default compatibility.
	for _, av := range versions {
		for _, compat := range av.Compatibilities {
			if compat.DefaultVersion {
				return awssdk.ToString(av.AddonVersion)
			}
		}
	}
	// Fallback: first compatible addonVersion entry.
	if len(versions) > 0 {
		return awssdk.ToString(versions[0].AddonVersion)
	}
	return ""
}

func (c *Collector) collectClusterVersions(ctx context.Context, eksClient eksAPI, limiter *rate.Limiter, eksCtx *domain.EKSContext, gaps *gapSet) {
	catalog := map[string]domain.EKSVersionSupport{}
	var nextToken *string
	for page := 0; page < maxListPages; page++ {
		if err := limiter.Wait(ctx); err != nil {
			gaps.add(domain.KindEKSClusterVersions, formatGapReason("eks:DescribeClusterVersions canceled", err))
			return
		}
		out, err := eksClient.DescribeClusterVersions(ctx, &eks.DescribeClusterVersionsInput{NextToken: nextToken})
		if err != nil {
			gaps.add(domain.KindEKSClusterVersions, formatGapReason("eks:DescribeClusterVersions failed", err))
			return
		}
		if out == nil {
			break
		}
		for _, s := range out.ClusterVersions {
			mm := majorMinor(awssdk.ToString(s.ClusterVersion))
			if mm == "" {
				continue
			}
			status := string(s.VersionStatus)
			if status == "" {
				status = string(s.Status)
			}
			if _, exists := catalog[mm]; !exists || status == "STANDARD_SUPPORT" {
				catalog[mm] = domain.EKSVersionSupport{
					Status:           status,
					EndOfStandardEnd: formatOrEmpty(s.EndOfStandardSupportDate),
					EndOfExtendedEnd: formatOrEmpty(s.EndOfExtendedSupportDate),
				}
			}
		}
		nextToken = out.NextToken
		if nextToken == nil || *nextToken == "" {
			break
		}
	}
	if len(catalog) > 0 {
		eksCtx.ClusterVersions = catalog
	}
}

func (c *Collector) listFargateProfiles(ctx context.Context, eksClient eksAPI, clusterName string, limiter *rate.Limiter) []string {
	var profiles []string
	var nextToken *string
	for page := 0; page < maxListPages; page++ {
		if err := limiter.Wait(ctx); err != nil {
			return profiles
		}
		out, err := eksClient.ListFargateProfiles(ctx, &eks.ListFargateProfilesInput{
			ClusterName: awssdk.String(clusterName),
			NextToken:   nextToken,
		})
		if err != nil || out == nil {
			// Non-blocking: omit Fargate profile names without adding a gap kind.
			return profiles
		}
		profiles = append(profiles, out.FargateProfileNames...)
		nextToken = out.NextToken
		if nextToken == nil || *nextToken == "" {
			break
		}
	}
	sort.Strings(profiles)
	return profiles
}
