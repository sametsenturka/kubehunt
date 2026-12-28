package eks

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/rules"
	"github.com/sametsenturka/kubehunt/internal/version"
)

const (
	rule501 = "KSCAN-EKS-501"
	rule502 = "KSCAN-EKS-502"
	rule503 = "KSCAN-EKS-503"
	rule504 = "KSCAN-EKS-504"
)

func lifecycleRules() []rules.Rule {
	return []rules.Rule{
		newOWASPRule(
			rule501,
			"EKS cluster runs on extended support or an unsupported Kubernetes version",
			"The EKS control plane Kubernetes minor version is in EXTENDED_SUPPORT (Medium) or UNSUPPORTED (High) status according to the live DescribeClusterVersions lifecycle catalog.",
			domain.SeverityMedium,
			owaspK07,
			nil,
			[]string{"EKSCluster"},
			[]domain.CapabilityID{domain.CapabilityEKSClusterDescribe, domain.CapabilityEKSClusterVersionsDescribe},
			"Upgrade the EKS cluster control plane to a Kubernetes minor version in STANDARD_SUPPORT, and upgrade managed node groups to match.",
			"Running on extended support incurs additional risk and cost, while unsupported Kubernetes versions no longer receive upstream security patches.",
			[]string{"security-hub:EKS.2"},
			func(state domain.ClusterState) int {
				eks := eksContext(state)
				if eks == nil || eks.Status == "DELETING" || eks.Status == "CREATING" {
					return 0
				}
				return 1
			},
			evaluateEKS501,
		),
		newOWASPRule(
			rule502,
			"EKS managed node group version lags cluster version",
			"A non-Auto Mode managed node group kubelet minor version is older than the cluster control plane minor version. A one-minor skew is allowed by Kubernetes version skew policy (Low hygiene); lagging by two or more minors is Medium.",
			domain.SeverityLow,
			owaspK07,
			nil,
			[]string{"EKSNodeGroup"},
			[]domain.CapabilityID{domain.CapabilityEKSClusterDescribe, domain.CapabilityEKSNodegroupsDescribe},
			"Plan managed node group version upgrades to keep kubelet minor versions close to the EKS control plane version (update-nodegroup-version).",
			"Node groups lagging behind control plane upgrades run older kubelet builds and miss kubelet security fixes.",
			nil,
			func(state domain.ClusterState) int {
				eks := eksContext(state)
				if eks == nil || eks.AutoMode {
					return 0
				}
				return len(eks.NodeGroups)
			},
			evaluateEKS502,
		),
		newOWASPRule(
			rule503,
			"EKS node group runs an unsupported or extended-support Kubernetes version",
			"A non-Auto Mode managed node group reports a Kubernetes minor version in EXTENDED_SUPPORT (Medium) or UNSUPPORTED (High) status in DescribeClusterVersions. Custom AMI node groups without a reported kubelet version are not counted as checked.",
			domain.SeverityHigh,
			owaspK07,
			nil,
			[]string{"EKSNodeGroup"},
			[]domain.CapabilityID{domain.CapabilityEKSClusterDescribe, domain.CapabilityEKSNodegroupsDescribe, domain.CapabilityEKSClusterVersionsDescribe},
			"Upgrade managed node group versions to a supported Kubernetes minor version (aws eks update-nodegroup-version) or update custom AMI kubelet builds.",
			"Node groups on unsupported kubelet versions lack security patches and may violate Kubernetes version skew support guarantees.",
			[]string{"security-hub:EKS.9"},
			func(state domain.ClusterState) int { return len(versionedNodeGroups(state)) },
			evaluateEKS503,
		),
		newOWASPRule(
			rule504,
			"EKS managed add-ons have version updates available",
			"An EKS managed add-on is running a version older than (different from) the default compatible add-on version reported by EKS. Evaluated only while the cluster status is ACTIVE.",
			domain.SeverityInfo,
			owaspK07,
			nil,
			[]string{"EKSAddon"},
			[]domain.CapabilityID{domain.CapabilityEKSClusterDescribe, domain.CapabilityEKSAddonsDescribe},
			"Review release notes for the managed add-on and update it with aws eks update-addon after verifying compatibility with cluster workloads.",
			"Updating managed add-ons regularly picks up bug fixes and security patches for core cluster networking and storage components.",
			nil,
			func(state domain.ClusterState) int {
				eks := eksContext(state)
				if eks == nil || eks.Status != "ACTIVE" {
					return 0
				}
				return len(eks.Addons)
			},
			evaluateEKS504,
		),
	}
}

func versionStatusSeverity(status string) domain.Severity {
	switch status {
	case "UNSUPPORTED":
		return domain.SeverityHigh
	case "EXTENDED_SUPPORT":
		return domain.SeverityMedium
	default:
		return ""
	}
}

func lifecycleDatesMessage(support domain.EKSVersionSupport) string {
	var parts []string
	if support.EndOfStandardEnd != "" {
		parts = append(parts, "standard support end: "+support.EndOfStandardEnd)
	}
	if support.EndOfExtendedEnd != "" {
		parts = append(parts, "extended support end: "+support.EndOfExtendedEnd)
	}
	if len(parts) == 0 {
		return "Lifecycle status reported by DescribeClusterVersions"
	}
	return "Lifecycle status reported by DescribeClusterVersions (" + strings.Join(parts, "; ") + ")"
}

func formatClusterVersionLabel(state domain.ClusterState) string {
	eks := eksContext(state)
	ver := eks.KubernetesVersion
	if !strings.HasPrefix(ver, "v") {
		ver = "v" + ver
	}
	return fmt.Sprintf("%s (%s)", clusterLabel(state), ver)
}

func evaluateEKS501(_ context.Context, state domain.ClusterState) []domain.Finding {
	eks := eksContext(state)
	if eks == nil || eks.Status == "DELETING" || eks.Status == "CREATING" {
		return nil
	}
	parsed, ok := version.ParseKubernetesVersion(eks.KubernetesVersion)
	if !ok {
		return nil
	}
	support, found := eks.ClusterVersions[parsed.MinorString()]
	if !found {
		return nil
	}
	severity := versionStatusSeverity(support.Status)
	if severity == "" {
		return nil
	}
	return []domain.Finding{{
		Resource:      clusterRef(state),
		ResourceLabel: formatClusterVersionLabel(state),
		Severity:      severity,
		Evidence: []domain.Evidence{
			{Field: "cluster.version", Value: eks.KubernetesVersion, Message: "EKS cluster control plane Kubernetes version"},
			{Field: "clusterVersions.versionStatus", Value: support.Status, Message: lifecycleDatesMessage(support)},
		},
	}}
}

func maxAllowedMinorLag(state domain.ClusterState) int {
	raw := state.Cloud.Parameters["maxAllowedMinorLag"]
	if raw == "" {
		return 0
	}
	parsed, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || parsed < 0 {
		return 0
	}
	return parsed
}

func evaluateEKS502(ctx context.Context, state domain.ClusterState) []domain.Finding {
	eks := eksContext(state)
	if eks == nil || eks.AutoMode {
		return nil
	}
	clusterVer, ok := version.ParseKubernetesVersion(eks.KubernetesVersion)
	if !ok {
		return nil
	}
	allowedLag := maxAllowedMinorLag(state)
	var findings []domain.Finding
	for _, ng := range eks.NodeGroups {
		if ctx.Err() != nil {
			return findings
		}
		ngVer, parsed := version.ParseKubernetesVersion(ng.Version)
		if !parsed {
			continue
		}
		lag := 0
		severity := domain.SeverityLow
		lagValue := ""
		switch {
		case ngVer.Major == clusterVer.Major && ngVer.Minor < clusterVer.Minor:
			lag = clusterVer.Minor - ngVer.Minor
			if lag >= 2 {
				severity = domain.SeverityMedium
			}
			lagValue = strconv.Itoa(lag)
		case ngVer.Major < clusterVer.Major:
			lag = 1000 // major version mismatch always exceeds allowedLag
			severity = domain.SeverityMedium
			lagValue = "major-version-mismatch"
		default:
			continue
		}
		if lag <= allowedLag {
			continue
		}
		ref, label := nodeGroupResource(state, ng)
		findings = append(findings, domain.Finding{
			Resource:      ref,
			ResourceLabel: label,
			Severity:      severity,
			Evidence: []domain.Evidence{
				{Field: "cluster.version", Value: eks.KubernetesVersion, Message: "Cluster control plane Kubernetes version"},
				{Field: "nodeGroup.version", Value: ng.Version, Message: "Managed node group Kubernetes version"},
				{Field: "nodeGroup.versionMinorLag", Value: lagValue, Message: "Node group minor version lag relative to the cluster control plane"},
			},
		})
	}
	return findings
}

func versionedNodeGroups(state domain.ClusterState) []domain.EKSNodeGroup {
	eks := eksContext(state)
	if eks == nil || eks.AutoMode {
		return nil
	}
	var out []domain.EKSNodeGroup
	for _, ng := range eks.NodeGroups {
		if strings.TrimSpace(ng.Version) == "" {
			continue
		}
		if _, ok := version.ParseKubernetesVersion(ng.Version); !ok {
			continue
		}
		out = append(out, ng)
	}
	return out
}

func evaluateEKS503(ctx context.Context, state domain.ClusterState) []domain.Finding {
	eks := eksContext(state)
	if eks == nil {
		return nil
	}
	var findings []domain.Finding
	for _, ng := range versionedNodeGroups(state) {
		if ctx.Err() != nil {
			return findings
		}
		parsed, _ := version.ParseKubernetesVersion(ng.Version)
		support, found := eks.ClusterVersions[parsed.MinorString()]
		if !found {
			continue
		}
		severity := versionStatusSeverity(support.Status)
		if severity == "" {
			continue
		}
		ref, label := nodeGroupResource(state, ng)
		findings = append(findings, domain.Finding{
			Resource:      ref,
			ResourceLabel: label,
			Severity:      severity,
			Evidence: []domain.Evidence{
				{Field: "clusterVersions.versionStatus", Value: support.Status, Message: lifecycleDatesMessage(support)},
				{Field: "nodeGroup.version", Value: ng.Version, Message: "Managed node group Kubernetes version"},
			},
		})
	}
	return findings
}

func evaluateEKS504(ctx context.Context, state domain.ClusterState) []domain.Finding {
	eks := eksContext(state)
	if eks == nil || eks.Status != "ACTIVE" {
		return nil
	}
	base := state.Cloud.NativeID
	if base == "" {
		base = clusterARN(state)
	}
	var findings []domain.Finding
	for _, addon := range eks.Addons {
		if ctx.Err() != nil {
			return findings
		}
		if addon.DefaultVersion == "" || addon.Version == addon.DefaultVersion {
			continue
		}
		findings = append(findings, domain.Finding{
			Resource:      domain.ResourceReference{APIVersion: "eks.amazonaws.com/v1", Kind: "EKSAddon", Name: base + "/addons/" + addon.Name},
			ResourceLabel: addon.Name + " (" + nonEmptyOr(addon.Version, "<unknown>") + ")",
			Evidence: []domain.Evidence{
				{Field: "addon.defaultVersion", Value: addon.DefaultVersion, Message: "Default compatible add-on version for the cluster Kubernetes version"},
				{Field: "addon.version", Value: nonEmptyOr(addon.Version, "<unknown>"), Message: "Currently installed EKS managed add-on version"},
			},
		})
	}
	return findings
}
