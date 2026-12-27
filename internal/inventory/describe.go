// Package inventory keeps a list of the cluster objects that matter for
// security, and notices what changed between two scans.
package inventory

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/ownership"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// Areas group kinds of objects for filters.
const (
	AreaWorkload  = "workload"
	AreaAccess    = "access"
	AreaNetwork   = "network"
	AreaNamespace = "namespace"
	AreaAdmission = "admission"
)

// kinds maps the tracked kinds to the collection that must have been readable.
var kinds = map[string]struct {
	area       string
	collection domain.ResourceKind
}{
	"Deployment":                       {AreaWorkload, domain.KindDeployments},
	"StatefulSet":                      {AreaWorkload, domain.KindStatefulSets},
	"DaemonSet":                        {AreaWorkload, domain.KindDaemonSets},
	"CronJob":                          {AreaWorkload, domain.KindCronJobs},
	"Pod":                              {AreaWorkload, domain.KindPods},
	"ServiceAccount":                   {AreaAccess, domain.KindServiceAccounts},
	"Role":                             {AreaAccess, domain.KindRoles},
	"ClusterRole":                      {AreaAccess, domain.KindClusterRoles},
	"RoleBinding":                      {AreaAccess, domain.KindRoleBindings},
	"ClusterRoleBinding":               {AreaAccess, domain.KindClusterRoleBindings},
	"Service":                          {AreaNetwork, domain.KindServices},
	"Ingress":                          {AreaNetwork, domain.KindIngresses},
	"NetworkPolicy":                    {AreaNetwork, domain.KindNetworkPolicies},
	"Namespace":                        {AreaNamespace, domain.KindNamespaces},
	"ValidatingWebhookConfiguration":   {AreaAdmission, domain.KindValidatingWebhookConfigurations},
	"ValidatingAdmissionPolicy":        {AreaAdmission, domain.KindValidatingAdmissionPolicies},
	"ValidatingAdmissionPolicyBinding": {AreaAdmission, domain.KindValidatingAdmissionPolicyBindings},
}

// settings collects values. Defaults and empty values are left out, so setting
// a default explicitly is not a change.
type settings map[string]string

func (settings settings) set(name, value string) {
	if value != "" {
		settings[name] = value
	}
}

func (settings settings) flag(name string, value *bool, standard bool) {
	if value != nil && *value != standard {
		settings[name] = strconv.FormatBool(*value)
	}
}

func (settings settings) on(name string, value bool) { settings.flag(name, &value, false) }

func number[T int32 | int64](value *T) string {
	if value == nil {
		return ""
	}
	return strconv.FormatInt(int64(*value), 10)
}

// set joins values in a stable order, because their order has no meaning.
func set(values []string) string {
	sorted := slices.Sorted(slices.Values(values))
	return strings.Join(slices.Compact(sorted), ", ")
}

func pairs(values map[string]string) []string {
	result := make([]string, 0, len(values))
	for key, value := range values {
		result = append(result, key+"="+value)
	}
	return result
}

func selector(value domain.LabelSelector) string {
	parts := pairs(value.MatchLabels)
	for _, item := range value.MatchExpressions {
		parts = append(parts, strings.TrimSpace(item.Key+" "+item.Operator+" "+set(item.Values)))
	}
	if len(parts) == 0 {
		return "everything"
	}
	return set(parts)
}

// describe lists the tracked objects of a scan.
func describe(state domain.ClusterState, owners *ownership.Index) []store.Resource {
	var resources []store.Resource
	add := func(kind string, metadata domain.Metadata, values settings) {
		resource := domain.ResourceReference{Kind: kind, Namespace: metadata.Namespace, Name: metadata.Name}
		owner := owners.Of(resource)
		resources = append(resources, store.Resource{
			Object: store.ObjectName(kind, metadata.Namespace, metadata.Name), Kind: kind, Namespace: metadata.Namespace, Name: metadata.Name,
			Team: owner.Team, TeamSource: string(owner.Source), Settings: values, UID: metadata.UID, Declared: owners.Declared(resource).Team,
		})
	}
	for kind, items := range map[string][]domain.Workload{"Deployment": state.Deployments, "StatefulSet": state.StatefulSets, "DaemonSet": state.DaemonSets, "CronJob": state.CronJobs} {
		for _, item := range items {
			values := pod(item.Template.Spec)
			if item.Replicas != nil && *item.Replicas != 1 {
				values.set("replicas", number(item.Replicas))
			}
			add(kind, item.Metadata, values)
		}
	}
	for _, item := range state.Pods {
		// The owner of a pod is tracked instead of its short-lived pods.
		if !slices.ContainsFunc(item.Metadata.Owners, func(owner domain.OwnerReference) bool { return owner.Controller }) {
			add("Pod", item.Metadata, pod(item.Spec))
		}
	}
	for _, item := range state.ServiceAccounts {
		values := settings{}
		values.flag("automountServiceAccountToken", item.AutomountServiceAccountToken, true)
		add("ServiceAccount", item.Metadata, values)
	}
	for kind, items := range map[string][]domain.Role{"Role": state.Roles, "ClusterRole": state.ClusterRoles} {
		for _, item := range items {
			add(kind, item.Metadata, role(item))
		}
	}
	for kind, items := range map[string][]domain.RoleBinding{"RoleBinding": state.RoleBindings, "ClusterRoleBinding": state.ClusterRoleBindings} {
		for _, item := range items {
			subjects := make([]string, len(item.Subjects))
			for index, subject := range item.Subjects {
				subjects[index] = store.ObjectName(subject.Kind, subject.Namespace, subject.Name)
			}
			values := settings{}
			values.set("role", item.RoleRef.Kind+"/"+item.RoleRef.Name)
			values.set("subjects", set(subjects))
			add(kind, item.Metadata, values)
		}
	}
	for _, item := range state.Services {
		add("Service", item.Metadata, service(item))
	}
	for _, item := range state.Ingresses {
		add("Ingress", item.Metadata, ingress(item))
	}
	for _, item := range state.NetworkPolicies {
		add("NetworkPolicy", item.Metadata, policy(item))
	}
	for _, item := range state.Namespaces {
		values := settings{}
		for name, value := range item.Metadata.Labels {
			if strings.HasPrefix(name, "pod-security.kubernetes.io/") {
				values.set(name, value)
			}
		}
		add("Namespace", item.Metadata, values)
	}
	for _, item := range state.ValidatingWebhookConfigurations {
		values := settings{}
		for _, webhook := range item.Webhooks {
			values.set("webhooks["+webhook.Name+"].failurePolicy", webhook.FailurePolicy)
		}
		add("ValidatingWebhookConfiguration", item.Metadata, values)
	}
	for _, item := range state.ValidatingAdmissionPolicies {
		values := settings{}
		values.set("failurePolicy", item.FailurePolicy)
		add("ValidatingAdmissionPolicy", item.Metadata, values)
	}
	for _, item := range state.ValidatingAdmissionPolicyBindings {
		values := settings{}
		values.set("policy", item.PolicyName)
		values.set("actions", set(item.ValidationActions))
		add("ValidatingAdmissionPolicyBinding", item.Metadata, values)
	}
	return resources
}

func pod(spec domain.PodSpec) settings {
	values := settings{}
	if spec.ServiceAccountName != "default" {
		values.set("serviceAccount", spec.ServiceAccountName)
	}
	values.flag("automountServiceAccountToken", spec.AutomountServiceAccountToken, true)
	values.on("hostNetwork", spec.HostNetwork)
	values.on("hostPID", spec.HostPID)
	values.on("hostIPC", spec.HostIPC)
	values.flag("runAsNonRoot", spec.SecurityContext.RunAsNonRoot, false)
	values.set("runAsUser", number(spec.SecurityContext.RunAsUser))
	values.set("seccompProfile", spec.SecurityContext.SeccompProfile)
	for _, volume := range spec.Volumes {
		source := volume.Type
		if volume.HostPath != "" {
			source = "hostPath " + volume.HostPath
		} else if volume.SecretName != "" {
			source = "secret " + volume.SecretName
		}
		values.set("volumes["+volume.Name+"]", source)
	}
	for list, containers := range map[string][]domain.Container{"containers": spec.Containers, "initContainers": spec.InitContainers} {
		for _, item := range containers {
			prefix := list + "[" + item.Name + "]."
			values.set(prefix+"image", item.Image)
			values.flag(prefix+"privileged", item.SecurityContext.Privileged, false)
			values.flag(prefix+"allowPrivilegeEscalation", item.SecurityContext.AllowPrivilegeEscalation, true)
			values.flag(prefix+"readOnlyRootFilesystem", item.SecurityContext.ReadOnlyRootFilesystem, false)
			values.flag(prefix+"runAsNonRoot", item.SecurityContext.RunAsNonRoot, false)
			values.set(prefix+"runAsUser", number(item.SecurityContext.RunAsUser))
			values.set(prefix+"capabilities.add", set(item.SecurityContext.AddedCapabilities))
			values.set(prefix+"capabilities.drop", set(item.SecurityContext.DroppedCapabilities))
			values.set(prefix+"seccompProfile", item.SecurityContext.SeccompProfile)
		}
	}
	return values
}

func role(item domain.Role) settings {
	values := settings{}
	rules := make([]string, len(item.Rules))
	for index, rule := range item.Rules {
		target := set(rule.Resources)
		if groups := set(rule.APIGroups); groups != "" {
			target += " in " + groups
		}
		if len(rule.ResourceNames) > 0 {
			target += " named " + set(rule.ResourceNames)
		}
		if len(rule.NonResourceURLs) > 0 {
			target = set(rule.NonResourceURLs)
		}
		rules[index] = set(rule.Verbs) + ": " + target
	}
	slices.Sort(rules)
	values.set("rules", strings.Join(slices.Compact(rules), "\n"))
	aggregated := make([]string, len(item.AggregationRule))
	for index, labels := range item.AggregationRule {
		aggregated[index] = selector(labels)
	}
	values.set("aggregates", set(aggregated))
	return values
}

func service(item domain.Service) settings {
	values := settings{}
	if item.Type != "ClusterIP" {
		values.set("type", item.Type)
	}
	values.set("externalName", item.ExternalName)
	values.set("externalIPs", set(item.ExternalIPs))
	values.set("selector", set(pairs(item.Selector)))
	ports := make([]string, len(item.Ports))
	for index, port := range item.Ports {
		ports[index] = fmt.Sprintf("%d/%s to %s", port.Port, port.Protocol, port.TargetPort)
	}
	values.set("ports", set(ports))
	return values
}

func ingress(item domain.Ingress) settings {
	values := settings{}
	if item.IngressClassName != nil {
		values.set("class", *item.IngressClassName)
	}
	backend := func(item domain.IngressBackend) string {
		if item.Resource != "" {
			return item.Resource
		}
		return item.ServiceName + ":" + item.ServicePort
	}
	if item.DefaultBackend != nil {
		values.set("defaultBackend", backend(*item.DefaultBackend))
	}
	var routes []string
	for _, rule := range item.Rules {
		for _, path := range rule.Paths {
			routes = append(routes, rule.Host+path.Path+" to "+backend(path.Backend))
		}
	}
	values.set("routes", set(routes))
	return values
}

func policy(item domain.NetworkPolicy) settings {
	values := settings{}
	values.set("appliesTo", selector(item.PodSelector))
	values.set("policyTypes", set(item.PolicyTypes))
	rule := func(peers []domain.NetworkPolicyPeer, ports []domain.NetworkPolicyPort) string {
		from, on := []string{}, []string{}
		for _, peer := range peers {
			var parts []string
			if peer.NamespaceSelector != nil {
				parts = append(parts, "namespaces "+selector(*peer.NamespaceSelector))
			}
			if peer.PodSelector != nil {
				parts = append(parts, "pods "+selector(*peer.PodSelector))
			}
			if peer.IPBlock != nil {
				block := peer.IPBlock.CIDR
				if len(peer.IPBlock.Except) > 0 {
					block += " except " + set(peer.IPBlock.Except)
				}
				parts = append(parts, block)
			}
			from = append(from, strings.Join(parts, " and "))
		}
		for _, port := range ports {
			name := port.Protocol + " " + port.Port
			if port.EndPort != nil {
				name += "-" + number(port.EndPort)
			}
			on = append(on, strings.TrimSpace(name))
		}
		peersText, portsText := set(from), set(on)
		if peersText == "" {
			peersText = "anywhere"
		}
		if portsText == "" {
			portsText = "every port"
		}
		return peersText + " on " + portsText
	}
	var ingress, egress []string
	for _, item := range item.Ingress {
		ingress = append(ingress, rule(item.From, item.Ports))
	}
	for _, item := range item.Egress {
		egress = append(egress, rule(item.To, item.Ports))
	}
	slices.Sort(ingress)
	slices.Sort(egress)
	values.set("ingress", strings.Join(ingress, "\n"))
	values.set("egress", strings.Join(egress, "\n"))
	return values
}
