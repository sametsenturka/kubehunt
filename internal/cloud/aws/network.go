package aws

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	ekstypes "github.com/aws/aws-sdk-go-v2/service/eks/types"
	"github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	elbv2types "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
	"golang.org/x/time/rate"

	"github.com/sametsenturka/kubehunt/internal/domain"
	kubeclient "github.com/sametsenturka/kubehunt/internal/kube/client"
)

const maxLoadBalancersPerScan = 200

func fetchLaunchTemplateData(ctx context.Context, ec2Client ec2API, lt *ekstypes.LaunchTemplateSpecification) (*ec2types.ResponseLaunchTemplateData, error) {
	in := &ec2.DescribeLaunchTemplateVersionsInput{
		LaunchTemplateId: lt.Id,
	}
	if lt.Id == nil || *lt.Id == "" {
		in.LaunchTemplateName = lt.Name
	}
	if lt.Version != nil && *lt.Version != "" {
		in.Versions = []string{*lt.Version}
	} else {
		in.Versions = []string{"$Default"}
	}
	out, err := ec2Client.DescribeLaunchTemplateVersions(ctx, in)
	if err != nil {
		return nil, err
	}
	if out == nil || len(out.LaunchTemplateVersions) == 0 || out.LaunchTemplateVersions[0].LaunchTemplateData == nil {
		return nil, errors.New("DescribeLaunchTemplateVersions returned no launch template data")
	}
	return out.LaunchTemplateVersions[0].LaunchTemplateData, nil
}

type sgCandidate struct {
	purpose string
	prio    int
}

// Priority: cluster (4) > load-balancer (3) > additional (2) > nodes (1).
func setSGPurpose(candidates map[string]sgCandidate, sgID, purpose string, prio int) {
	if sgID == "" {
		return
	}
	if existing, ok := candidates[sgID]; ok && existing.prio >= prio {
		return
	}
	candidates[sgID] = sgCandidate{purpose: purpose, prio: prio}
}

func (c *Collector) collectNetwork(ctx context.Context, clients *Clients, spec kubeclient.CloudAccess, cluster *ekstypes.Cluster, ltSGIDs []string, accountID string, network *domain.CloudNetworkContext, ec2Limiter *rate.Limiter, gaps *gapSet) {
	candidates := map[string]sgCandidate{}
	clusterVPCID := ""
	if cluster.ResourcesVpcConfig != nil {
		clusterVPCID = awssdk.ToString(cluster.ResourcesVpcConfig.VpcId)
		if cluster.ResourcesVpcConfig.ClusterSecurityGroupId != nil {
			setSGPurpose(candidates, awssdk.ToString(cluster.ResourcesVpcConfig.ClusterSecurityGroupId), "cluster", 4)
		}
		for _, id := range cluster.ResourcesVpcConfig.SecurityGroupIds {
			setSGPurpose(candidates, id, "additional", 2)
		}
	}
	for _, id := range ltSGIDs {
		setSGPurpose(candidates, id, "nodes", 1)
	}

	c.collectLoadBalancers(ctx, clients, spec, cluster, clusterVPCID, candidates, network, gaps)
	c.collectSecurityGroups(ctx, clients.EC2, spec.Region, accountID, candidates, network, ec2Limiter, gaps)
}

func (c *Collector) collectLoadBalancers(ctx context.Context, clients *Clients, spec kubeclient.CloudAccess, cluster *ekstypes.Cluster, clusterVPCID string, candidates map[string]sgCandidate, network *domain.CloudNetworkContext, gaps *gapSet) {
	if clients.ELB == nil {
		gaps.add(domain.KindCloudLoadBalancers, "elastic load balancing client not configured")
		return
	}

	// List all load balancers (ELB v2 uses Marker/NextMarker pagination).
	var allLBs []elbv2types.LoadBalancer
	marker := ""
	for page := 0; page < maxListPages; page++ {
		in := &elasticloadbalancingv2.DescribeLoadBalancersInput{}
		if marker != "" {
			in.Marker = awssdk.String(marker)
		}
		out, err := clients.ELB.DescribeLoadBalancers(ctx, in)
		if err != nil {
			gaps.add(domain.KindCloudLoadBalancers, formatGapReason("elasticloadbalancing:DescribeLoadBalancers failed", err))
			return
		}
		if out == nil {
			break
		}
		allLBs = append(allLBs, out.LoadBalancers...)
		if out.NextMarker == nil || *out.NextMarker == "" {
			break
		}
		marker = *out.NextMarker
	}

	// Best-effort tags in batches of 20 ARNs.
	tagsByARN := map[string]map[string]string{}
	var arns []string
	for _, lb := range allLBs {
		if arn := awssdk.ToString(lb.LoadBalancerArn); arn != "" {
			arns = append(arns, arn)
		}
	}
	for start := 0; start < len(arns); start += 20 {
		end := start + 20
		if end > len(arns) {
			end = len(arns)
		}
		out, err := clients.ELB.DescribeTags(ctx, &elasticloadbalancingv2.DescribeTagsInput{ResourceArns: arns[start:end]})
		if err != nil || out == nil {
			continue
		}
		for _, td := range out.TagDescriptions {
			m := map[string]string{}
			for _, t := range td.Tags {
				if t.Key != nil {
					m[awssdk.ToString(t.Key)] = awssdk.ToString(t.Value)
				}
			}
			tagsByARN[awssdk.ToString(td.ResourceArn)] = m
		}
	}

	clusterName := awssdk.ToString(cluster.Name)
	included := 0
	for _, lb := range allLBs {
		lbVPC := awssdk.ToString(lb.VpcId)
		tags := tagsByARN[awssdk.ToString(lb.LoadBalancerArn)]
		vpcMatch := clusterVPCID != "" && lbVPC == clusterVPCID
		tagMatch := hasClusterLBTag(tags, clusterName)
		if !vpcMatch && !tagMatch {
			continue
		}
		if included >= maxLoadBalancersPerScan {
			break
		}
		included++

		clb := domain.CloudLoadBalancer{
			ARN:              awssdk.ToString(lb.LoadBalancerArn),
			Name:             awssdk.ToString(lb.LoadBalancerName),
			Scheme:           string(lb.Scheme),
			DNSName:          awssdk.ToString(lb.DNSName),
			VPCID:            lbVPC,
			SecurityGroupIDs: sortedCopyStrings(lb.SecurityGroups),
			Tags:             copyStringMap(tags, true),
		}
		for _, sgID := range lb.SecurityGroups {
			setSGPurpose(candidates, sgID, "load-balancer", 3)
		}

		lbMarker := ""
		lbListenersFailed := false
		for page := 0; page < maxListPages; page++ {
			in := &elasticloadbalancingv2.DescribeListenersInput{LoadBalancerArn: lb.LoadBalancerArn}
			if lbMarker != "" {
				in.Marker = awssdk.String(lbMarker)
			}
			lout, err := clients.ELB.DescribeListeners(ctx, in)
			if err != nil {
				gaps.add(domain.KindCloudLoadBalancers, formatGapReason("elasticloadbalancing:DescribeListeners failed", err))
				lbListenersFailed = true
				break
			}
			if lout == nil {
				break
			}
			for _, l := range lout.Listeners {
				listener := domain.CloudListener{
					ARN:      awssdk.ToString(l.ListenerArn),
					Port:     awssdk.ToInt32(l.Port),
					Protocol: string(l.Protocol),
				}
				if len(l.DefaultActions) > 0 {
					action := l.DefaultActions[0]
					listener.DefaultActionType = string(action.Type)
					if action.RedirectConfig != nil {
						listener.DefaultRedirectProtocol = awssdk.ToString(action.RedirectConfig.Protocol)
					}
				}
				clb.Listeners = append(clb.Listeners, listener)
			}
			if lout.NextMarker == nil || *lout.NextMarker == "" {
				break
			}
			lbMarker = *lout.NextMarker
		}
		if lbListenersFailed {
			clb.Listeners = nil
		}
		sort.Slice(clb.Listeners, func(i, j int) bool {
			if clb.Listeners[i].Port != clb.Listeners[j].Port {
				return clb.Listeners[i].Port < clb.Listeners[j].Port
			}
			return clb.Listeners[i].Protocol < clb.Listeners[j].Protocol
		})
		network.LoadBalancers = append(network.LoadBalancers, clb)
	}
	sort.Slice(network.LoadBalancers, func(i, j int) bool { return network.LoadBalancers[i].ARN < network.LoadBalancers[j].ARN })
}

func hasClusterLBTag(tags map[string]string, clusterName string) bool {
	ownedOrShared := func(v string) bool { return strings.EqualFold(v, "owned") || strings.EqualFold(v, "shared") }
	if tags == nil {
		return false
	}
	if v, ok := tags["elbv2.k8s.aws/cluster"]; ok && ownedOrShared(v) {
		return true
	}
	if clusterName != "" {
		if v, ok := tags["kubernetes.io/cluster/"+clusterName]; ok && ownedOrShared(v) {
			return true
		}
	}
	return false
}

func (c *Collector) collectSecurityGroups(ctx context.Context, ec2Client ec2API, region, accountID string, candidates map[string]sgCandidate, network *domain.CloudNetworkContext, ec2Limiter *rate.Limiter, gaps *gapSet) {
	if len(candidates) == 0 {
		return
	}
	if ec2Client == nil {
		gaps.add(domain.KindEC2SecurityGroups, "ec2 client not configured")
		return
	}
	sgIDs := make([]string, 0, len(candidates))
	for id := range candidates {
		sgIDs = append(sgIDs, id)
	}
	sort.Strings(sgIDs)

	type sgInfo struct {
		name string
		vpc  string
		arn  string
	}
	infos := map[string]sgInfo{}
	for start := 0; start < len(sgIDs); start += 100 {
		end := start + 100
		if end > len(sgIDs) {
			end = len(sgIDs)
		}
		nextToken := ""
		for page := 0; page < maxListPages; page++ {
			if err := ec2Limiter.Wait(ctx); err != nil {
				gaps.add(domain.KindEC2SecurityGroups, formatGapReason("ec2:DescribeSecurityGroups canceled", err))
				return
			}
			in := &ec2.DescribeSecurityGroupsInput{GroupIds: sgIDs[start:end]}
			if nextToken != "" {
				in.NextToken = awssdk.String(nextToken)
			}
			out, err := ec2Client.DescribeSecurityGroups(ctx, in)
			if err != nil {
				gaps.add(domain.KindEC2SecurityGroups, formatGapReason("ec2:DescribeSecurityGroups failed", err))
				return
			}
			if out == nil {
				break
			}
			for _, sg := range out.SecurityGroups {
				id := awssdk.ToString(sg.GroupId)
				infos[id] = sgInfo{
					name: awssdk.ToString(sg.GroupName),
					vpc:  awssdk.ToString(sg.VpcId),
					arn:  awssdk.ToString(sg.SecurityGroupArn),
				}
			}
			if out.NextToken == nil || *out.NextToken == "" {
				break
			}
			nextToken = *out.NextToken
		}
	}

	for _, sgID := range sgIDs {
		cand := candidates[sgID]
		info := infos[sgID]
		arn := info.arn
		if arn == "" {
			arn = fmt.Sprintf("arn:aws:ec2:%s:%s:security-group/%s", region, accountID, sgID)
		}
		sg := domain.CloudSecurityGroup{
			ID:      sgID,
			ARN:     arn,
			Name:    info.name,
			VPCID:   info.vpc,
			Purpose: cand.purpose,
		}

		rulesFailed := false
		nextToken := ""
		for page := 0; page < maxListPages; page++ {
			if err := ec2Limiter.Wait(ctx); err != nil {
				gaps.add(domain.KindEC2SecurityGroups, formatGapReason("ec2:DescribeSecurityGroupRules canceled", err))
				rulesFailed = true
				break
			}
			in := &ec2.DescribeSecurityGroupRulesInput{
				Filters: []ec2types.Filter{{Name: awssdk.String("group-id"), Values: []string{sgID}}},
			}
			if nextToken != "" {
				in.NextToken = awssdk.String(nextToken)
			}
			out, err := ec2Client.DescribeSecurityGroupRules(ctx, in)
			if err != nil {
				gaps.add(domain.KindEC2SecurityGroups, formatGapReason("ec2:DescribeSecurityGroupRules failed", err))
				rulesFailed = true
				break
			}
			if out == nil {
				break
			}
			for _, r := range out.SecurityGroupRules {
				rule := domain.SecurityGroupRule{
					Egress:   awssdk.ToBool(r.IsEgress),
					Protocol: awssdk.ToString(r.IpProtocol),
					FromPort: -1,
					ToPort:   -1,
					CidrIPv4: awssdk.ToString(r.CidrIpv4),
					CidrIPv6: awssdk.ToString(r.CidrIpv6),
				}
				if r.FromPort != nil {
					rule.FromPort = *r.FromPort
				}
				if r.ToPort != nil {
					rule.ToPort = *r.ToPort
				}
				if r.ReferencedGroupInfo != nil {
					rule.GroupID = awssdk.ToString(r.ReferencedGroupInfo.GroupId)
				}
				sg.Rules = append(sg.Rules, rule)
			}
			if out.NextToken == nil || *out.NextToken == "" {
				break
			}
			nextToken = *out.NextToken
		}
		if rulesFailed {
			sg.Rules = nil
		}
		sort.Slice(sg.Rules, func(i, j int) bool {
			a, b := sg.Rules[i], sg.Rules[j]
			if a.Egress != b.Egress {
				return !a.Egress
			}
			if a.Protocol != b.Protocol {
				return a.Protocol < b.Protocol
			}
			if a.FromPort != b.FromPort {
				return a.FromPort < b.FromPort
			}
			return a.CidrIPv4 < b.CidrIPv4
		})
		network.SecurityGroups = append(network.SecurityGroups, sg)
	}
	sort.Slice(network.SecurityGroups, func(i, j int) bool { return network.SecurityGroups[i].ID < network.SecurityGroups[j].ID })
}
