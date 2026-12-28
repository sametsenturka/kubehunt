package eks

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/rules"
)

const (
	rule101 = "KSCAN-EKS-101"
	rule102 = "KSCAN-EKS-102"
	rule103 = "KSCAN-EKS-103"
	rule104 = "KSCAN-EKS-104"
	rule105 = "KSCAN-EKS-105"
	rule106 = "KSCAN-EKS-106"
	rule107 = "KSCAN-EKS-107"
	rule108 = "KSCAN-EKS-108"
	rule109 = "KSCAN-EKS-109"
)

func networkRules() []rules.Rule {
	clusterCaps := []domain.CapabilityID{domain.CapabilityEKSClusterDescribe}
	sgCaps := []domain.CapabilityID{domain.CapabilityEKSClusterDescribe, domain.CapabilityEC2SecurityGroupsDescribe}
	ltCaps := []domain.CapabilityID{domain.CapabilityEKSClusterDescribe, domain.CapabilityEKSNodegroupsDescribe, domain.CapabilityEC2LaunchTemplatesDescribe}
	return []rules.Rule{
		newOWASPRule(
			rule101,
			"EKS API endpoint allows unfiltered public access",
			"The Amazon EKS public Kubernetes API endpoint is enabled and admits all IPv4 and/or IPv6 source addresses (0.0.0.0/0 or ::/0, or default CIDRs when none are configured). This is narrower than Security Hub EKS.1, which fails on any public endpoint.",
			domain.SeverityHigh,
			owaspK06,
			nil,
			[]string{"EKSCluster"},
			clusterCaps,
			"Disable public endpoint access (endpointPublicAccess=false) or restrict publicAccessCidrs to trusted administrator networks.",
			"Unfiltered public exposure of the Kubernetes API server increases the attack surface for external authentication attacks.",
			nil,
			func(state domain.ClusterState) int {
				if state.Cloud.Parameters["allowUnrestrictedPublicAPI"] == "true" {
					return 0
				}
				return 1
			},
			evaluateEKS101,
		),
		newOWASPRule(
			rule102,
			"EKS API endpoint is publicly reachable (EKS.1 parity check)",
			"Strict Security Hub EKS.1 parity check: flags any cluster with endpointPublicAccess=true regardless of publicAccessCidrs restrictions, unlike KSCAN-EKS-101 which only flags unfiltered CIDRs.",
			domain.SeverityLow,
			owaspK06,
			[]domain.OWASPCategory{owaspK09},
			[]string{"EKSCluster"},
			clusterCaps,
			"Set endpointPublicAccess to false and use private endpoint access where operationally feasible, or accept the residual exposure explicitly.",
			"Any internet-reachable Kubernetes API endpoint exposes an authentication surface even when restricted by CIDR allowlists.",
			[]string{"security-hub:EKS.1"},
			func(domain.ClusterState) int { return 1 },
			evaluateEKS102,
		),
		newOWASPRule(
			rule103,
			"EKS cluster private endpoint access is disabled",
			"Private endpoint access to the EKS control plane is disabled. Enabling the private endpoint provides a defense-in-depth network path for VPC-internal clients.",
			domain.SeverityLow,
			owaspK05,
			[]domain.OWASPCategory{owaspK06},
			[]string{"EKSCluster"},
			clusterCaps,
			"Enable endpointPrivateAccess on the EKS cluster and route management traffic over private VPC networking where practical.",
			"Disabling private API server connectivity removes a network segmentation layer for cluster management traffic.",
			nil,
			func(domain.ClusterState) int { return 1 },
			evaluateEKS103,
		),
		newOWASPRule(
			rule104,
			"Security group attached to EKS nodes or cluster allows unrestricted SSH/RDP ingress",
			"A cluster, node, or additional security group permits ingress from 0.0.0.0/0 or ::/0 to SSH (22), RDP (3389), or all ports (-1). Load-balancer purpose security groups are out of scope.",
			domain.SeverityHigh,
			owaspK05,
			[]domain.OWASPCategory{owaspK06},
			[]string{"EC2SecurityGroup"},
			sgCaps,
			"Restrict SSH and RDP ingress in security group rules to specific bastion or administrator CIDR ranges, or disable public node IP assignments.",
			"Open remote administration ports on cluster or node security groups allow untrusted network sources to reach host management services.",
			nil,
			countScopedSGs,
			evaluateEKS104,
		),
		newOWASPRule(
			rule105,
			"Node security group permits unrestricted NodePort range ingress",
			"A cluster, node, or additional security group allows ingress from all IPv4/IPv6 addresses to TCP ports overlapping the Kubernetes NodePort range 30000-32767 (or protocol -1).",
			domain.SeverityMedium,
			owaspK06,
			nil,
			[]string{"EC2SecurityGroup"},
			sgCaps,
			"Restrict security group rules covering ports 30000-32767 to known load balancer or administrator CIDR ranges, and prefer LoadBalancer services over direct NodePort exposure.",
			"Broad NodePort security group rules expose node-level service ports directly to the internet.",
			nil,
			countScopedSGs,
			evaluateEKS105,
		),
		newOWASPRule(
			rule106,
			"Internet-facing load balancer forwards traffic over unencrypted HTTP",
			"An internet-facing load balancer has an HTTP listener whose default action forwards traffic to targets rather than redirecting clients to HTTPS.",
			domain.SeverityMedium,
			owaspK06,
			nil,
			[]string{"AWSElasticLoadBalancer"},
			[]domain.CapabilityID{domain.CapabilityEKSClusterDescribe, domain.CapabilityELBDescribe},
			"Configure HTTP listeners on internet-facing load balancers to redirect to HTTPS, and serve application traffic through TLS listeners.",
			"Unencrypted HTTP forwarding on internet-facing load balancers exposes session tokens and application traffic to network interception.",
			nil,
			countInternetFacingLBs,
			evaluateEKS106,
		),
		newOWASPRule(
			rule107,
			"EKS node IMDSv1 is allowed on node group launch template",
			"A managed node group with a custom launch template allows IMDSv1 (httpTokens is not required). IMDSv1 lacks session-oriented request protections and is easier for compromised pods to abuse.",
			domain.SeverityMedium,
			owaspK08,
			nil,
			[]string{"EKSNodeGroup"},
			ltCaps,
			"Set launch template MetadataOptions HttpTokens to required. Verify node daemons and instance agents that still rely on IMDSv1 before enforcing.",
			"Allowing IMDSv1 on worker nodes lets workloads reach instance metadata endpoints with simple unauthenticated HTTP requests.",
			nil,
			countIMDSObservedNodeGroups,
			evaluateEKS107,
		),
		newOWASPRule(
			rule108,
			"EKS node metadata hop limit exposes IMDS to pods",
			"A managed node group requires IMDSv2 tokens but sets the metadata hop limit to 2 or higher, allowing non-hostNetwork pods to reach instance metadata credentials unless network policies block IMDS.",
			domain.SeverityMedium,
			owaspK08,
			[]domain.OWASPCategory{owaspK05},
			[]string{"EKSNodeGroup"},
			ltCaps,
			"Set HttpPutResponseHopLimit to 1 when pods use IRSA or EKS Pod Identity, and restrict egress to 169.254.169.254 and fd00:ec2::254 with Kubernetes NetworkPolicy.",
			"An IMDS hop limit >= 2 permits bridged pod network namespaces to obtain instance metadata tokens and assume the node IAM role.",
			nil,
			func(state domain.ClusterState) int {
				if state.Cloud.Parameters["allowPodMetadataAccess"] == "true" {
					return 0
				}
				return countIMDSObservedNodeGroups(state)
			},
			evaluateEKS108,
		),
		newOWASPRule(
			rule109,
			"Load balancer security group allows all-port ingress from everywhere",
			"A security group attached to an internet-facing load balancer permits ingress on all ports and protocols (IpProtocol -1) from 0.0.0.0/0 or ::/0, including non-listener ports.",
			domain.SeverityHigh,
			owaspK06,
			nil,
			[]string{"EC2SecurityGroup"},
			[]domain.CapabilityID{domain.CapabilityEKSClusterDescribe, domain.CapabilityELBDescribe, domain.CapabilityEC2SecurityGroupsDescribe},
			"Replace all-port (-1) ingress rules on load balancer security groups with rules limited to the exact listener ports and approved source ranges.",
			"An all-port security group attached to a public load balancer exposes backend or administrative listeners beyond the intended public ports.",
			nil,
			countInternetLBSecurityGroups,
			evaluateEKS109,
		),
	}
}

func hasUnrestrictedCIDR(cidrs []string) bool {
	for _, cidr := range cidrs {
		trimmed := strings.TrimSpace(cidr)
		if trimmed == "0.0.0.0/0" || trimmed == "::/0" {
			return true
		}
	}
	return false
}

func evaluateEKS101(_ context.Context, state domain.ClusterState) []domain.Finding {
	eks := eksContext(state)
	if eks == nil || !eks.EndpointPublicAccess {
		return nil
	}
	if state.Cloud.Parameters["allowUnrestrictedPublicAPI"] == "true" {
		return nil
	}
	cidrs := sortedUnique(eks.PublicAccessCidrs)
	value := joinedSorted(cidrs)
	msg := "Public access is enabled with CIDRs allowing all source addresses: " + value
	if len(cidrs) == 0 {
		value = "0.0.0.0/0"
		msg = "Public access is enabled with no restricting CIDRs; AWS defaults publicAccessCidrs to 0.0.0.0/0"
	} else if !hasUnrestrictedCIDR(cidrs) {
		return nil
	}
	return []domain.Finding{clusterFinding(state, []domain.Evidence{
		{Field: "resourcesVpcConfig.endpointPublicAccess", Value: "true", Message: "EKS public API endpoint access is enabled"},
		{Field: "resourcesVpcConfig.publicAccessCidrs", Value: value, Message: msg},
	})}
}

func evaluateEKS102(_ context.Context, state domain.ClusterState) []domain.Finding {
	eks := eksContext(state)
	if eks == nil || !eks.EndpointPublicAccess {
		return nil
	}
	return []domain.Finding{clusterFinding(state, []domain.Evidence{
		{Field: "resourcesVpcConfig.endpointPublicAccess", Value: "true", Message: "EKS public endpoint access is enabled (Security Hub EKS.1 flags any public endpoint)"},
		{Field: "resourcesVpcConfig.publicAccessCidrs", Value: joinedSorted(eks.PublicAccessCidrs), Message: "Configured publicAccessCidrs for the public endpoint"},
	})}
}

func evaluateEKS103(_ context.Context, state domain.ClusterState) []domain.Finding {
	eks := eksContext(state)
	if eks == nil || eks.EndpointPrivateAccess {
		return nil
	}
	return []domain.Finding{clusterFinding(state, []domain.Evidence{{
		Field:   "resourcesVpcConfig.endpointPrivateAccess",
		Value:   "false",
		Message: "Private endpoint access is disabled; clients inside the VPC must use the public endpoint or alternative connectivity",
	}})}
}

func scopedSecurityGroups(state domain.ClusterState) []domain.CloudSecurityGroup {
	network := networkContext(state)
	if network == nil {
		return nil
	}
	var out []domain.CloudSecurityGroup
	for _, sg := range network.SecurityGroups {
		if inScopeNodeSG(sg.Purpose) {
			out = append(out, sg)
		}
	}
	return out
}

func countScopedSGs(state domain.ClusterState) int {
	return len(scopedSecurityGroups(state))
}

func openWorldCIDR(rule domain.SecurityGroupRule) string {
	if strings.TrimSpace(rule.CidrIPv4) == "0.0.0.0/0" {
		return "0.0.0.0/0"
	}
	if strings.TrimSpace(rule.CidrIPv6) == "::/0" {
		return "::/0"
	}
	return ""
}

func portRangeCovers(rule domain.SecurityGroupRule, port int32) bool {
	if rule.Protocol == "-1" {
		return true
	}
	if rule.Protocol != "" && !strings.EqualFold(rule.Protocol, "tcp") {
		return false
	}
	return rule.FromPort <= port && port <= rule.ToPort
}

func portRangeOverlaps(rule domain.SecurityGroupRule, low, high int32) bool {
	if rule.Protocol == "-1" {
		return true
	}
	if rule.Protocol != "" && !strings.EqualFold(rule.Protocol, "tcp") {
		return false
	}
	if rule.FromPort > rule.ToPort {
		return false
	}
	start := rule.FromPort
	if start < low {
		start = low
	}
	end := rule.ToPort
	if end > high {
		end = high
	}
	return start <= end
}

func describeSGRule(rule domain.SecurityGroupRule) string {
	cidr := strings.TrimSpace(rule.CidrIPv4)
	if cidr == "" {
		cidr = strings.TrimSpace(rule.CidrIPv6)
	}
	return fmt.Sprintf("%s proto=%s ports=%d-%d", cidr, nonEmptyOr(rule.Protocol, "-1"), rule.FromPort, rule.ToPort)
}

func countNodePortServices(state domain.ClusterState) int {
	count := 0
	for _, svc := range state.Services {
		if svc.Type == "NodePort" {
			count++
		}
	}
	return count
}

func evaluateEKS104(ctx context.Context, state domain.ClusterState) []domain.Finding {
	var findings []domain.Finding
	for _, sg := range scopedSecurityGroups(state) {
		if ctx.Err() != nil {
			return findings
		}
		var offenders []string
		var openCIDRs []string
		for _, rule := range sg.Rules {
			if rule.Egress {
				continue
			}
			cidr := openWorldCIDR(rule)
			if cidr == "" {
				continue
			}
			if portRangeCovers(rule, 22) || portRangeCovers(rule, 3389) {
				offenders = append(offenders, describeSGRule(rule))
				openCIDRs = append(openCIDRs, cidr)
			}
		}
		if len(offenders) == 0 {
			continue
		}
		ref := domain.ResourceReference{APIVersion: "ec2.amazonaws.com/v1", Kind: "EC2SecurityGroup", Name: sgResourceName(sg, state.Cloud)}
		findings = append(findings, domain.Finding{
			Resource:      ref,
			ResourceLabel: sgLabel(sg),
			Evidence: []domain.Evidence{
				{Field: "securityGroupRules.cidr", Value: joinedSorted(openCIDRs), Message: "Security group ingress rules allow unrestricted source addresses"},
				{Field: "securityGroupRules.ingress", Value: joinedSorted(offenders), Message: "Ingress rules covering SSH (22), RDP (3389), or all ports (-1) from any source"},
			},
		})
	}
	return findings
}

func evaluateEKS105(ctx context.Context, state domain.ClusterState) []domain.Finding {
	nodePortCount := countNodePortServices(state)
	var findings []domain.Finding
	for _, sg := range scopedSecurityGroups(state) {
		if ctx.Err() != nil {
			return findings
		}
		var offenders []string
		for _, rule := range sg.Rules {
			if rule.Egress {
				continue
			}
			if openWorldCIDR(rule) == "" {
				continue
			}
			if portRangeOverlaps(rule, 30000, 32767) {
				offenders = append(offenders, describeSGRule(rule))
			}
		}
		if len(offenders) == 0 {
			continue
		}
		ref := domain.ResourceReference{APIVersion: "ec2.amazonaws.com/v1", Kind: "EC2SecurityGroup", Name: sgResourceName(sg, state.Cloud)}
		findings = append(findings, domain.Finding{
			Resource:      ref,
			ResourceLabel: sgLabel(sg),
			Evidence: []domain.Evidence{{
				Field:   "securityGroupRules.ingress",
				Value:   joinedSorted(offenders),
				Message: fmt.Sprintf("Security group ingress allows the NodePort range 30000-32767 from any source; %d NodePort Kubernetes Service(s) currently exist in the cluster", nodePortCount),
			}},
		})
	}
	return findings
}

func countInternetFacingLBs(state domain.ClusterState) int {
	network := networkContext(state)
	if network == nil {
		return 0
	}
	count := 0
	for _, lb := range network.LoadBalancers {
		if lb.Scheme == "internet-facing" {
			count++
		}
	}
	return count
}

func lbResourceRef(state domain.ClusterState, lb domain.CloudLoadBalancer) domain.ResourceReference {
	arn := lb.ARN
	if arn == "" {
		arn = "arn:aws:elasticloadbalancing:" + state.Cloud.Region + ":" + state.Cloud.ScopeID + ":loadbalancer/" + lb.Name
	}
	return domain.ResourceReference{APIVersion: "elasticloadbalancing.amazonaws.com/v2", Kind: "AWSElasticLoadBalancer", Name: arn}
}

func evaluateEKS106(ctx context.Context, state domain.ClusterState) []domain.Finding {
	network := networkContext(state)
	if network == nil {
		return nil
	}
	var findings []domain.Finding
	for _, lb := range network.LoadBalancers {
		if ctx.Err() != nil {
			return findings
		}
		if lb.Scheme != "internet-facing" {
			continue
		}
		var ports []string
		for _, listener := range lb.Listeners {
			if strings.EqualFold(listener.Protocol, "HTTP") && listener.DefaultActionType == "forward" {
				ports = append(ports, strconv.Itoa(int(listener.Port)))
			}
		}
		if len(ports) == 0 {
			continue
		}
		findings = append(findings, domain.Finding{
			Resource:      lbResourceRef(state, lb),
			ResourceLabel: lb.Name,
			Evidence: []domain.Evidence{
				{Field: "listeners.defaultActionType", Value: "forward", Message: "HTTP listener default action forwards traffic without redirecting to HTTPS"},
				{Field: "listeners.port", Value: joinedSorted(ports), Message: "Internet-facing load balancer listener ports serving unencrypted HTTP"},
				{Field: "listeners.protocol", Value: "HTTP", Message: "Listener accepts unencrypted HTTP traffic"},
				{Field: "scheme", Value: lb.Scheme, Message: "Load balancer scheme is internet-facing"},
			},
		})
	}
	return findings
}

func imdsObservedNodeGroups(state domain.ClusterState) []domain.EKSNodeGroup {
	eks := eksContext(state)
	if eks == nil || eks.AutoMode {
		return nil
	}
	var out []domain.EKSNodeGroup
	for _, ng := range eks.NodeGroups {
		if ng.LaunchTemplateID != "" && ng.IMDSObserved {
			out = append(out, ng)
		}
	}
	return out
}

func countIMDSObservedNodeGroups(state domain.ClusterState) int {
	return len(imdsObservedNodeGroups(state))
}

func evaluateEKS107(ctx context.Context, state domain.ClusterState) []domain.Finding {
	var findings []domain.Finding
	for _, ng := range imdsObservedNodeGroups(state) {
		if ctx.Err() != nil {
			return findings
		}
		if ng.IMDSTokens == "required" {
			continue
		}
		ref, label := nodeGroupResource(state, ng)
		tokens := nonEmptyOr(ng.IMDSTokens, "optional")
		findings = append(findings, domain.Finding{
			Resource:      ref,
			ResourceLabel: label,
			Evidence: []domain.Evidence{
				{Field: "launchTemplate.metadataOptions.httpTokens", Value: tokens, Message: "Launch template metadata options do not require IMDSv2 session tokens"},
				{Field: "nodeGroup.launchTemplateId", Value: ng.LaunchTemplateID, Message: "Custom launch template attached to the EKS managed node group"},
			},
		})
	}
	return findings
}

func evaluateEKS108(ctx context.Context, state domain.ClusterState) []domain.Finding {
	if state.Cloud.Parameters["allowPodMetadataAccess"] == "true" {
		return nil
	}
	var findings []domain.Finding
	for _, ng := range imdsObservedNodeGroups(state) {
		if ctx.Err() != nil {
			return findings
		}
		if ng.IMDSTokens != "required" || ng.IMDSHopLimit < 2 {
			continue
		}
		ref, label := nodeGroupResource(state, ng)
		findings = append(findings, domain.Finding{
			Resource:      ref,
			ResourceLabel: label,
			Evidence: []domain.Evidence{
				{Field: "launchTemplate.metadataOptions.httpPutResponseHopLimit", Value: strconv.Itoa(ng.IMDSHopLimit), Message: "Metadata hop limit >= 2 lets non-hostNetwork pods obtain IMDSv2 tokens"},
				{Field: "launchTemplate.metadataOptions.httpTokens", Value: ng.IMDSTokens, Message: "IMDSv2 tokens are required, but hop limit permits pod namespace traversal"},
			},
		})
	}
	return findings
}

func internetFacingLBSecurityGroupIDs(state domain.ClusterState) map[string]bool {
	network := networkContext(state)
	ids := make(map[string]bool)
	if network == nil {
		return ids
	}
	for _, lb := range network.LoadBalancers {
		if lb.Scheme != "internet-facing" {
			continue
		}
		for _, id := range lb.SecurityGroupIDs {
			ids[id] = true
		}
	}
	return ids
}

func internetLBSecurityGroups(state domain.ClusterState) []domain.CloudSecurityGroup {
	network := networkContext(state)
	if network == nil {
		return nil
	}
	ids := internetFacingLBSecurityGroupIDs(state)
	var out []domain.CloudSecurityGroup
	for _, sg := range network.SecurityGroups {
		if ids[sg.ID] {
			out = append(out, sg)
		}
	}
	return out
}

func countInternetLBSecurityGroups(state domain.ClusterState) int {
	return len(internetLBSecurityGroups(state))
}

func evaluateEKS109(ctx context.Context, state domain.ClusterState) []domain.Finding {
	var findings []domain.Finding
	for _, sg := range internetLBSecurityGroups(state) {
		if ctx.Err() != nil {
			return findings
		}
		var offenders []string
		for _, rule := range sg.Rules {
			if rule.Egress || rule.Protocol != "-1" {
				continue
			}
			if openWorldCIDR(rule) != "" {
				offenders = append(offenders, describeSGRule(rule))
			}
		}
		if len(offenders) == 0 {
			continue
		}
		ref := domain.ResourceReference{APIVersion: "ec2.amazonaws.com/v1", Kind: "EC2SecurityGroup", Name: sgResourceName(sg, state.Cloud)}
		findings = append(findings, domain.Finding{
			Resource:      ref,
			ResourceLabel: sgLabel(sg),
			Evidence: []domain.Evidence{
				{Field: "loadBalancer.scheme", Value: "internet-facing", Message: "Security group is attached to an internet-facing load balancer"},
				{Field: "securityGroupRules.ingress", Value: joinedSorted(offenders), Message: "Security group allows all ports and protocols (-1) from unrestricted source CIDRs"},
			},
		})
	}
	return findings
}
