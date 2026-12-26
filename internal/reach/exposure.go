package reach

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/domain"
)

func addExposures(state domain.ClusterState, graph *domain.NetworkGraph, classes []class) {
	services := make(map[string]domain.Service, len(state.Services))
	for _, service := range state.Services {
		services[service.Metadata.Namespace+"/"+service.Metadata.Name] = service
		kind := entryKind(service)
		if kind == "" || len(service.Selector) == 0 {
			continue
		}
		for _, item := range classes {
			if !selects(service, item) {
				continue
			}
			ports := servicePorts(service, "", item.ports)
			if ports.empty() {
				continue
			}
			exposure := domain.NetworkExposure{Via: "Service/" + service.Metadata.Namespace + "/" + service.Metadata.Name, Kind: kind, Ports: ports.String()}
			if internalLoadBalancer(service) {
				exposure.Status = domain.ExposureInternal
				exposure.Message = "The load balancer is annotated as internal."
			} else {
				exposure.Status, exposure.Ports, exposure.Message = publicIngress(item, ports)
			}
			appendExposure(&graph.Nodes[item.node], exposure)
		}
	}
	for _, ingress := range state.Ingresses {
		type route struct{ host, service, port string }
		var routes []route
		if ingress.DefaultBackend != nil {
			routes = append(routes, route{"any host", ingress.DefaultBackend.ServiceName, ingress.DefaultBackend.ServicePort})
		}
		for _, rule := range ingress.Rules {
			host := rule.Host
			if host == "" {
				host = "any host"
			}
			for _, path := range rule.Paths {
				routes = append(routes, route{host, path.Backend.ServiceName, path.Backend.ServicePort})
			}
		}
		for _, route := range routes {
			service, found := services[ingress.Metadata.Namespace+"/"+route.service]
			if !found || len(service.Selector) == 0 {
				continue
			}
			for _, item := range classes {
				if !selects(service, item) {
					continue
				}
				ports := servicePorts(service, route.port, item.ports)
				if ports.empty() {
					continue
				}
				appendExposure(&graph.Nodes[item.node], domain.NetworkExposure{
					Via: "Ingress/" + ingress.Metadata.Namespace + "/" + ingress.Metadata.Name, Kind: "Ingress", Ports: ports.String(), Status: domain.ExposureProxied,
					Message: fmt.Sprintf("Routes %s through an ingress controller. The controller's own reachability is not assessed.", route.host),
				})
			}
		}
	}
	for index := range graph.Nodes {
		sort.SliceStable(graph.Nodes[index].Exposures, func(left, right int) bool {
			return graph.Nodes[index].Exposures[left].Via < graph.Nodes[index].Exposures[right].Via
		})
	}
}

func appendExposure(node *domain.NetworkNode, exposure domain.NetworkExposure) {
	for index, existing := range node.Exposures {
		if existing.Via != exposure.Via {
			continue
		}
		if existing.Ports == exposure.Ports && (existing.Status == exposure.Status || existing.Public()) {
			return
		}
		// Pods of one workload can be treated differently. Keep the exposed one.
		if existing.Ports == exposure.Ports && exposure.Public() {
			node.Exposures[index] = exposure
			return
		}
	}
	node.Exposures = append(node.Exposures, exposure)
}

func entryKind(service domain.Service) string {
	switch {
	case service.Type == "LoadBalancer":
		return "LoadBalancer"
	case service.Type == "NodePort":
		return "NodePort"
	case len(service.ExternalIPs) > 0:
		return "ExternalIP"
	default:
		return ""
	}
}

func selects(service domain.Service, item class) bool {
	return service.Metadata.Namespace == item.namespace && domain.LabelSelector{MatchLabels: service.Selector}.Matches(item.labels)
}

// servicePorts returns the container ports behind a Service. An empty wanted
// value selects every Service port; otherwise it is a port name or number.
func servicePorts(service domain.Service, wanted string, destination []domain.ContainerPort) portSet {
	result := portSet{}
	for _, port := range service.Ports {
		if wanted != "" && wanted != port.Name && wanted != strconv.Itoa(int(port.Port)) {
			continue
		}
		target := port.TargetPort
		if target == "" || target == "0" {
			target = strconv.Itoa(int(port.Port))
		}
		result = result.union(resolvePorts([]domain.NetworkPolicyPort{{Protocol: port.Protocol, Port: target}}, destination))
	}
	return result
}

// publicIngress decides whether policy admits public sources on the ports.
func publicIngress(item class, ports portSet) (domain.ExposureStatus, string, string) {
	if item.host {
		return domain.ExposureOpen, ports.String(), "The workload uses the host network, so NetworkPolicy handling is CNI-specific."
	}
	if len(item.ingress) == 0 {
		return domain.ExposureOpen, ports.String(), "No NetworkPolicy isolates ingress."
	}
	open, restricted := portSet{}, portSet{}
	var ranges []string
	for _, policy := range item.ingress {
		for _, rule := range policy.Ingress {
			admitted := resolvePorts(rule.Ports, item.ports).intersect(ports)
			if admitted.empty() {
				continue
			}
			if len(rule.From) == 0 {
				open = open.union(admitted)
			}
			for _, peer := range rule.From {
				if peer.IPBlock == nil || !publicCIDR(peer.IPBlock.CIDR) {
					continue
				}
				if anyAddress(*peer.IPBlock) {
					open = open.union(admitted)
					continue
				}
				restricted = restricted.union(admitted)
				ranges = append(ranges, peer.IPBlock.CIDR)
			}
		}
	}
	switch {
	case !open.empty():
		return domain.ExposureOpen, open.String(), "NetworkPolicy admits every source."
	case !restricted.empty():
		sort.Strings(ranges)
		return domain.ExposureRestricted, restricted.String(), "NetworkPolicy admits public ranges: " + strings.Join(ranges, ", ") + "."
	default:
		return domain.ExposureBlocked, ports.String(), "An entry point exists, but NetworkPolicy admits no public source. Source address translation can change this."
	}
}

func internalLoadBalancer(service domain.Service) bool {
	if service.Type != "LoadBalancer" {
		return false
	}
	annotations := service.Metadata.Annotations
	for key, internal := range map[string][]string{
		"service.beta.kubernetes.io/aws-load-balancer-scheme":     {"internal"},
		"service.beta.kubernetes.io/aws-load-balancer-internal":   {"true", "0.0.0.0/0"},
		"service.beta.kubernetes.io/azure-load-balancer-internal": {"true"},
		"networking.gke.io/load-balancer-type":                    {"internal"},
		"cloud.google.com/load-balancer-type":                     {"internal"},
	} {
		for _, value := range internal {
			if strings.EqualFold(annotations[key], value) {
				return true
			}
		}
	}
	return false
}
