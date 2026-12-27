package custom

import (
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/rules/workload"
	"github.com/sametsenturka/kubehunt/internal/sast"
)

// Object is what an expression sees of one Kubernetes object. It comes from the
// normalized model of KubeHunt, so it never has the value of an environment
// variable or the contents of a Secret. Only the fields of its kind are set.
type Object struct {
	Kind            string            `json:"kind" help:"The kind, such as Deployment."`
	Name            string            `json:"name" help:"The name of the object."`
	Namespace       string            `json:"namespace,omitempty" help:"The namespace, empty for cluster-wide objects."`
	Labels          map[string]string `json:"labels,omitempty" help:"The labels of the object."`
	Annotations     map[string]string `json:"annotations,omitempty" help:"The annotations of the object. Values that look like a secret are hidden."`
	NamespaceLabels map[string]string `json:"namespaceLabels,omitempty" help:"The labels of the namespace that the object is in."`

	Replicas                     *int32            `json:"replicas,omitempty" help:"How many Pods the workload asks for."`
	PodLabels                    map[string]string `json:"podLabels,omitempty" help:"The labels of the Pods."`
	ServiceAccountName           string            `json:"serviceAccountName,omitempty" help:"The service account of the Pods."`
	AutomountServiceAccountToken *bool             `json:"automountServiceAccountToken,omitempty" help:"Whether Pods get a token, if the object says so."`
	HostNetwork                  bool              `json:"hostNetwork,omitempty" help:"Whether Pods use the network of the node."`
	HostPID                      bool              `json:"hostPID,omitempty" help:"Whether Pods see the processes of the node."`
	HostIPC                      bool              `json:"hostIPC,omitempty" help:"Whether Pods share memory with the node."`
	NodeName                     string            `json:"nodeName,omitempty" help:"The node of a Pod."`
	SecurityContext              PodSecurity       `json:"securityContext,omitempty" help:"The security settings of the whole Pod."`
	Containers                   []Container       `json:"containers,omitempty" help:"The containers of the Pods."`
	InitContainers               []Container       `json:"initContainers,omitempty" help:"The containers that run before the others."`
	EphemeralContainers          []Container       `json:"ephemeralContainers,omitempty" help:"The containers that someone added for debugging."`
	Volumes                      []Volume          `json:"volumes,omitempty" help:"The volumes of the Pods."`

	Type         string            `json:"type,omitempty" help:"The type of a Service, such as LoadBalancer."`
	Selector     map[string]string `json:"selector,omitempty" help:"The labels that a Service selects."`
	ClusterIP    string            `json:"clusterIP,omitempty" help:"The address of a Service in the cluster."`
	ExternalName string            `json:"externalName,omitempty" help:"The outside name of a Service."`
	ExternalIPs  []string          `json:"externalIPs,omitempty" help:"The outside addresses of a Service."`
	Ports        []ServicePort     `json:"ports,omitempty" help:"The ports of a Service."`

	IngressClassName string        `json:"ingressClassName,omitempty" help:"The class of an Ingress."`
	Hosts            []IngressHost `json:"hosts,omitempty" help:"The host names of an Ingress with their paths."`

	Secrets          []string `json:"secrets,omitempty" help:"The names of the Secrets of a ServiceAccount."`
	ImagePullSecrets []string `json:"imagePullSecrets,omitempty" help:"The names of the Secrets that a ServiceAccount pulls images with."`

	Rules    []PolicyRule  `json:"rules,omitempty" help:"What a Role or a ClusterRole allows."`
	RoleRef  RoleReference `json:"roleRef,omitempty" help:"The role that a binding grants."`
	Subjects []Subject     `json:"subjects,omitempty" help:"Who gets the role of a binding."`

	PodSelector map[string]string `json:"podSelector,omitempty" help:"The labels that a NetworkPolicy selects. Empty selects every Pod."`
	PolicyTypes []string          `json:"policyTypes,omitempty" help:"Ingress and Egress, as far as a NetworkPolicy controls them."`
	Ingress     []TrafficRule     `json:"ingress,omitempty" help:"The incoming traffic that a NetworkPolicy allows."`
	Egress      []TrafficRule     `json:"egress,omitempty" help:"The outgoing traffic that a NetworkPolicy allows."`
}

type PodSecurity struct {
	RunAsNonRoot   *bool  `json:"runAsNonRoot,omitempty" help:"Whether a container that runs as root is refused."`
	RunAsUser      *int64 `json:"runAsUser,omitempty" help:"The user ID of the processes."`
	SeccompProfile string `json:"seccompProfile,omitempty" help:"The seccomp profile, such as RuntimeDefault."`
	HostProcess    *bool  `json:"hostProcess,omitempty" help:"Whether a Windows container runs on the host."`
}

type Container struct {
	Name            string            `json:"name" help:"The name of the container."`
	Image           string            `json:"image,omitempty" help:"The image as the object names it."`
	Ports           []ContainerPort   `json:"ports,omitempty" help:"The ports of the container."`
	Resources       Resources         `json:"resources,omitempty" help:"What the container asks for and can use."`
	SecurityContext ContainerSecurity `json:"securityContext,omitempty" help:"The security settings of the container."`
	VolumeMounts    []VolumeMount     `json:"volumeMounts,omitempty" help:"Where the container sees the volumes."`
	SecretEnv       []SecretEnv       `json:"secretEnv,omitempty" help:"The environment variables that come from Secrets, without their values."`
}

type ContainerPort struct {
	Name          string `json:"name,omitempty" help:"The name of the port."`
	Protocol      string `json:"protocol,omitempty" help:"TCP, UDP, or SCTP."`
	ContainerPort int32  `json:"containerPort,omitempty" help:"The port in the container."`
	HostPort      int32  `json:"hostPort,omitempty" help:"The port on the node, or 0."`
}

type Resources struct {
	Limits   Amounts `json:"limits,omitempty" help:"The most that the container can use, such as memory and cpu."`
	Requests Amounts `json:"requests,omitempty" help:"What the container is sure to get."`
}

// Amounts maps resources to quantities. An example in a rule can write a plain
// number, such as cpu: 1.
type Amounts map[string]string

func (amounts *Amounts) UnmarshalJSON(data []byte) error {
	var values map[string]any
	if err := json.Unmarshal(data, &values); err != nil {
		return err
	}
	*amounts = make(Amounts, len(values))
	for name, value := range values {
		switch value.(type) {
		case string, float64:
			(*amounts)[name] = fmt.Sprint(value)
		default:
			return fmt.Errorf("%s must be an amount such as 512Mi", name)
		}
	}
	return nil
}

type ContainerSecurity struct {
	Privileged               *bool        `json:"privileged,omitempty" help:"Whether the container has almost every right of the node."`
	AllowPrivilegeEscalation *bool        `json:"allowPrivilegeEscalation,omitempty" help:"Whether a process can get more rights than its parent."`
	ReadOnlyRootFilesystem   *bool        `json:"readOnlyRootFilesystem,omitempty" help:"Whether the container cannot write to its own files."`
	RunAsNonRoot             *bool        `json:"runAsNonRoot,omitempty" help:"Whether the container is refused if it runs as root."`
	RunAsUser                *int64       `json:"runAsUser,omitempty" help:"The user ID of the processes."`
	Capabilities             Capabilities `json:"capabilities,omitempty" help:"The Linux capabilities of the container."`
	SeccompProfile           string       `json:"seccompProfile,omitempty" help:"The seccomp profile, such as RuntimeDefault."`
	HostProcess              *bool        `json:"hostProcess,omitempty" help:"Whether a Windows container runs on the host."`
}

type Capabilities struct {
	Add  []string `json:"add,omitempty" help:"The added capabilities."`
	Drop []string `json:"drop,omitempty" help:"The removed capabilities."`
}

type VolumeMount struct {
	Name      string `json:"name,omitempty" help:"The name of the volume."`
	MountPath string `json:"mountPath,omitempty" help:"The path in the container."`
	ReadOnly  bool   `json:"readOnly,omitempty" help:"Whether the container cannot write there."`
}

type SecretEnv struct {
	Name       string `json:"name,omitempty" help:"The name of the variable, or the prefix if all keys are used."`
	SecretName string `json:"secretName,omitempty" help:"The name of the Secret."`
	SecretKey  string `json:"secretKey,omitempty" help:"The key in the Secret, empty if all keys are used."`
}

type Volume struct {
	Name       string `json:"name,omitempty" help:"The name of the volume."`
	Type       string `json:"type,omitempty" help:"The type, such as hostPath or configMap."`
	HostPath   string `json:"hostPath,omitempty" help:"The path on the node."`
	SecretName string `json:"secretName,omitempty" help:"The name of the Secret in the volume."`
}

type ServicePort struct {
	Name       string `json:"name,omitempty" help:"The name of the port."`
	Protocol   string `json:"protocol,omitempty" help:"TCP, UDP, or SCTP."`
	Port       int32  `json:"port,omitempty" help:"The port of the Service."`
	TargetPort string `json:"targetPort,omitempty" help:"The port of the Pods, as text."`
	NodePort   int32  `json:"nodePort,omitempty" help:"The port on every node, or 0."`
}

type IngressHost struct {
	Host  string        `json:"host,omitempty" help:"The host name, empty for every host."`
	Paths []IngressPath `json:"paths,omitempty" help:"The paths of the host."`
}

type IngressPath struct {
	Path        string `json:"path,omitempty" help:"The path of the address."`
	PathType    string `json:"pathType,omitempty" help:"Exact, Prefix, or ImplementationSpecific."`
	ServiceName string `json:"serviceName,omitempty" help:"The Service that gets the traffic."`
	ServicePort string `json:"servicePort,omitempty" help:"The port of the Service, as text."`
}

type PolicyRule struct {
	Verbs           []string `json:"verbs,omitempty" help:"The allowed verbs."`
	APIGroups       []string `json:"apiGroups,omitempty" help:"The API groups."`
	Resources       []string `json:"resources,omitempty" help:"The kinds of resources."`
	ResourceNames   []string `json:"resourceNames,omitempty" help:"The only objects that the rule covers, if there are any."`
	NonResourceURLs []string `json:"nonResourceURLs,omitempty" help:"The paths of the API server."`
}

type RoleReference struct {
	Kind string `json:"kind,omitempty" help:"Role or ClusterRole."`
	Name string `json:"name,omitempty" help:"The name of the role."`
}

type Subject struct {
	Kind      string `json:"kind,omitempty" help:"User, Group, or ServiceAccount."`
	Namespace string `json:"namespace,omitempty" help:"The namespace of a ServiceAccount."`
	Name      string `json:"name,omitempty" help:"The name of the subject."`
}

type TrafficRule struct {
	Peers []Peer       `json:"peers,omitempty" help:"The other ends. Empty allows everyone."`
	Ports []PolicyPort `json:"ports,omitempty" help:"The ports. Empty allows all of them."`
}

type Peer struct {
	CIDR            string   `json:"cidr,omitempty" help:"A range of addresses."`
	Except          []string `json:"except,omitempty" help:"The ranges that are left out."`
	AnyPod          bool     `json:"anyPod,omitempty" help:"Whether every Pod of the chosen namespaces matches."`
	OtherNamespaces bool     `json:"otherNamespaces,omitempty" help:"Whether the peer can be in another namespace."`
	EveryNamespace  bool     `json:"everyNamespace,omitempty" help:"Whether every namespace matches."`
	PodLabels       Amounts  `json:"podLabels,omitempty" help:"The labels of the Pods."`
	NamespaceLabels Amounts  `json:"namespaceLabels,omitempty" help:"The labels of the namespaces."`
}

type PolicyPort struct {
	Protocol string `json:"protocol,omitempty" help:"TCP, UDP, or SCTP."`
	Port     string `json:"port,omitempty" help:"The port as text, empty for all of them."`
	EndPort  int32  `json:"endPort,omitempty" help:"The last port of a range, or 0."`
}

// hidden stands for a value that looks like a secret.
const hidden = "[redacted]"

type item struct {
	object    *Object
	reference domain.ResourceReference
}

// Inventory holds the objects of one scan in the form that rules read.
type Inventory struct {
	kinds map[string][]item
	gaps  map[string]string
}

// kinds lists what rules can check, with where it comes from.
var kinds = []struct {
	name, version string
	source        domain.ResourceKind
}{
	{"Deployment", "apps/v1", domain.KindDeployments}, {"StatefulSet", "apps/v1", domain.KindStatefulSets}, {"DaemonSet", "apps/v1", domain.KindDaemonSets},
	{"ReplicaSet", "apps/v1", domain.KindReplicaSets}, {"Job", "batch/v1", domain.KindJobs}, {"CronJob", "batch/v1", domain.KindCronJobs}, {"Pod", "v1", domain.KindPods},
	{"Service", "v1", domain.KindServices}, {"Ingress", "networking.k8s.io/v1", domain.KindIngresses}, {"NetworkPolicy", "networking.k8s.io/v1", domain.KindNetworkPolicies},
	{"Namespace", "v1", domain.KindNamespaces}, {"ServiceAccount", "v1", domain.KindServiceAccounts},
	{"Role", "rbac.authorization.k8s.io/v1", domain.KindRoles}, {"ClusterRole", "rbac.authorization.k8s.io/v1", domain.KindClusterRoles},
	{"RoleBinding", "rbac.authorization.k8s.io/v1", domain.KindRoleBindings}, {"ClusterRoleBinding", "rbac.authorization.k8s.io/v1", domain.KindClusterRoleBindings},
}

// Kinds returns the kinds that rules can check.
func Kinds() []string {
	names := make([]string, len(kinds))
	for index, kind := range kinds {
		names[index] = kind.name
	}
	return names
}

// NewInventory prepares the objects of a scan. What a controller manages is
// left out, because its owner has the same settings.
func NewInventory(state domain.ClusterState) *Inventory {
	inventory := &Inventory{kinds: map[string][]item{}, gaps: map[string]string{}}
	versions := map[string]string{}
	for _, kind := range kinds {
		versions[kind.name] = kind.version
		for _, gap := range state.Gaps {
			if gap.Kind == kind.source {
				inventory.gaps[kind.name] = gap.Reason
			}
		}
	}
	namespaces := map[string]map[string]string{}
	for _, namespace := range state.Namespaces {
		namespaces[namespace.Metadata.Name] = safe(namespace.Metadata.Labels)
	}
	add := func(kind string, metadata domain.Metadata, fill func(*Object)) {
		object := &Object{
			Kind: kind, Name: metadata.Name, Namespace: metadata.Namespace, Labels: safe(metadata.Labels), Annotations: safe(metadata.Annotations),
			NamespaceLabels: namespaces[metadata.Namespace],
		}
		if fill != nil {
			fill(object)
		}
		inventory.kinds[kind] = append(inventory.kinds[kind], item{object, domain.ResourceReference{APIVersion: versions[kind], Kind: kind, Namespace: metadata.Namespace, Name: metadata.Name, UID: metadata.UID}})
	}
	for _, group := range []struct {
		kind  string
		items []domain.Workload
	}{{"Deployment", state.Deployments}, {"StatefulSet", state.StatefulSets}, {"DaemonSet", state.DaemonSets}, {"ReplicaSet", state.ReplicaSets}, {"Job", state.Jobs}, {"CronJob", state.CronJobs}} {
		for _, workload := range group.items {
			if managed(workload.Metadata, state) {
				continue
			}
			add(group.kind, workload.Metadata, func(object *Object) {
				object.Replicas, object.PodLabels = workload.Replicas, safe(workload.Template.Labels)
				object.pod(workload.Template.Spec)
			})
		}
	}
	for _, pod := range state.Pods {
		if managed(pod.Metadata, state) {
			continue
		}
		add("Pod", pod.Metadata, func(object *Object) {
			object.PodLabels = object.Labels
			object.pod(pod.Spec)
		})
	}
	for _, service := range state.Services {
		add("Service", service.Metadata, func(object *Object) {
			object.Type, object.Selector, object.ClusterIP, object.ExternalName, object.ExternalIPs = service.Type, service.Selector, service.ClusterIP, service.ExternalName, service.ExternalIPs
			for _, port := range service.Ports {
				object.Ports = append(object.Ports, ServicePort(port))
			}
		})
	}
	for _, ingress := range state.Ingresses {
		add("Ingress", ingress.Metadata, func(object *Object) { object.route(ingress) })
	}
	for _, policy := range state.NetworkPolicies {
		add("NetworkPolicy", policy.Metadata, func(object *Object) {
			object.PodSelector, object.PolicyTypes = flat(policy.PodSelector), policy.PolicyTypes
			for _, rule := range policy.Ingress {
				object.Ingress = append(object.Ingress, traffic(rule.From, rule.Ports))
			}
			for _, rule := range policy.Egress {
				object.Egress = append(object.Egress, traffic(rule.To, rule.Ports))
			}
		})
	}
	for _, namespace := range state.Namespaces {
		add("Namespace", namespace.Metadata, func(object *Object) { object.NamespaceLabels = object.Labels })
	}
	for _, account := range state.ServiceAccounts {
		add("ServiceAccount", account.Metadata, func(object *Object) {
			object.AutomountServiceAccountToken = account.AutomountServiceAccountToken
			object.Secrets, object.ImagePullSecrets = names(account.Secrets), names(account.ImagePullSecrets)
		})
	}
	for _, group := range []struct {
		kind  string
		items []domain.Role
	}{{"Role", state.Roles}, {"ClusterRole", state.ClusterRoles}} {
		for _, role := range group.items {
			add(group.kind, role.Metadata, func(object *Object) {
				for _, rule := range role.Rules {
					object.Rules = append(object.Rules, PolicyRule(rule))
				}
			})
		}
	}
	for _, group := range []struct {
		kind  string
		items []domain.RoleBinding
	}{{"RoleBinding", state.RoleBindings}, {"ClusterRoleBinding", state.ClusterRoleBindings}} {
		for _, binding := range group.items {
			add(group.kind, binding.Metadata, func(object *Object) {
				object.RoleRef = RoleReference{Kind: binding.RoleRef.Kind, Name: binding.RoleRef.Name}
				for _, subject := range binding.Subjects {
					object.Subjects = append(object.Subjects, Subject{Kind: subject.Kind, Namespace: subject.Namespace, Name: subject.Name})
				}
			})
		}
	}
	return inventory
}

func managed(metadata domain.Metadata, state domain.ClusterState) bool {
	_, found := workload.Owner(domain.Pod{Metadata: metadata}, state)
	return found
}

func names(items []domain.LocalReference) []string {
	var result []string
	for _, item := range items {
		result = append(result, item.Name)
	}
	return result
}

// safe hides labels and annotations that look like a secret.
func safe(values map[string]string) map[string]string {
	result := maps.Clone(values)
	for name, value := range values {
		if sast.LooksSecret(name, value) {
			result[name] = hidden
		}
	}
	return result
}

// flat writes a selector as labels. A condition other than equality keeps its
// key with the operator, so that the selector never looks empty.
func flat(selector domain.LabelSelector) map[string]string {
	result := maps.Clone(selector.MatchLabels)
	for _, condition := range selector.MatchExpressions {
		if result == nil {
			result = map[string]string{}
		}
		result[condition.Key] = strings.TrimSpace(condition.Operator + " " + strings.Join(condition.Values, ","))
	}
	return result
}

func traffic(peers []domain.NetworkPolicyPeer, ports []domain.NetworkPolicyPort) TrafficRule {
	var result TrafficRule
	for _, peer := range peers {
		var item Peer
		if peer.IPBlock != nil {
			item.CIDR, item.Except = peer.IPBlock.CIDR, peer.IPBlock.Except
		} else {
			item.AnyPod = peer.PodSelector == nil
			if peer.PodSelector != nil {
				item.PodLabels = flat(*peer.PodSelector)
				item.AnyPod = len(item.PodLabels) == 0
			}
			if peer.NamespaceSelector != nil {
				item.OtherNamespaces, item.NamespaceLabels = true, flat(*peer.NamespaceSelector)
				item.EveryNamespace = len(item.NamespaceLabels) == 0
			}
		}
		result.Peers = append(result.Peers, item)
	}
	for _, port := range ports {
		item := PolicyPort{Protocol: port.Protocol, Port: port.Port}
		if port.EndPort != nil {
			item.EndPort = *port.EndPort
		}
		result.Ports = append(result.Ports, item)
	}
	return result
}

func (object *Object) route(ingress domain.Ingress) {
	if ingress.IngressClassName != nil {
		object.IngressClassName = *ingress.IngressClassName
	}
	if backend := ingress.DefaultBackend; backend != nil {
		object.Hosts = append(object.Hosts, IngressHost{Paths: []IngressPath{{ServiceName: backend.ServiceName, ServicePort: backend.ServicePort}}})
	}
	for _, rule := range ingress.Rules {
		host := IngressHost{Host: rule.Host}
		for _, path := range rule.Paths {
			host.Paths = append(host.Paths, IngressPath{Path: path.Path, PathType: path.PathType, ServiceName: path.Backend.ServiceName, ServicePort: path.Backend.ServicePort})
		}
		object.Hosts = append(object.Hosts, host)
	}
}

func (object *Object) pod(spec domain.PodSpec) {
	object.ServiceAccountName, object.AutomountServiceAccountToken, object.NodeName = spec.ServiceAccountName, spec.AutomountServiceAccountToken, spec.NodeName
	object.HostNetwork, object.HostPID, object.HostIPC = spec.HostNetwork, spec.HostPID, spec.HostIPC
	object.SecurityContext = PodSecurity(spec.SecurityContext)
	object.Containers, object.InitContainers, object.EphemeralContainers = containers(spec.Containers), containers(spec.InitContainers), containers(spec.EphemeralContainers)
	for _, volume := range spec.Volumes {
		object.Volumes = append(object.Volumes, Volume(volume))
	}
}

func containers(items []domain.Container) []Container {
	var result []Container
	for _, item := range items {
		security := item.SecurityContext
		container := Container{
			Name: item.Name, Image: item.Image, Resources: Resources{Limits: item.Limits, Requests: item.Requests},
			SecurityContext: ContainerSecurity{
				Privileged: security.Privileged, AllowPrivilegeEscalation: security.AllowPrivilegeEscalation, ReadOnlyRootFilesystem: security.ReadOnlyRootFilesystem,
				RunAsNonRoot: security.RunAsNonRoot, RunAsUser: security.RunAsUser, SeccompProfile: security.SeccompProfile, HostProcess: security.HostProcess,
				Capabilities: Capabilities{Add: security.AddedCapabilities, Drop: security.DroppedCapabilities},
			},
		}
		for _, port := range item.Ports {
			container.Ports = append(container.Ports, ContainerPort{Name: port.Name, Protocol: port.Protocol, ContainerPort: port.Port, HostPort: port.HostPort})
		}
		for _, mount := range item.VolumeMounts {
			container.VolumeMounts = append(container.VolumeMounts, VolumeMount{Name: mount.Name, MountPath: mount.MountPath, ReadOnly: mount.ReadOnly})
		}
		for _, variable := range item.SecretEnvironmentVariables {
			container.SecretEnv = append(container.SecretEnv, SecretEnv{Name: variable.Name, SecretName: variable.SecretName, SecretKey: variable.SecretKey})
		}
		for _, source := range item.SecretEnvironmentSources {
			container.SecretEnv = append(container.SecretEnv, SecretEnv{Name: source.Prefix, SecretName: source.SecretName})
		}
		result = append(result, container)
	}
	return result
}

// Field describes one field for the people who write expressions.
type Field struct {
	Path string `json:"path"`
	Type string `json:"type"`
	Help string `json:"help"`
	// Kinds lists the kinds that set the field, or nothing if all do.
	Kinds []string `json:"kinds,omitempty"`
}

var (
	podKinds   = []string{"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "Pod"}
	fieldKinds = map[string][]string{
		"replicas": {"Deployment", "StatefulSet", "ReplicaSet"}, "podLabels": podKinds, "serviceAccountName": podKinds, "automountServiceAccountToken": append(slices.Clone(podKinds), "ServiceAccount"),
		"hostNetwork": podKinds, "hostPID": podKinds, "hostIPC": podKinds, "nodeName": {"Pod"}, "securityContext": podKinds, "containers": podKinds, "initContainers": podKinds, "ephemeralContainers": {"Pod"}, "volumes": podKinds,
		"type": {"Service"}, "selector": {"Service"}, "clusterIP": {"Service"}, "externalName": {"Service"}, "externalIPs": {"Service"}, "ports": {"Service"},
		"ingressClassName": {"Ingress"}, "hosts": {"Ingress"}, "secrets": {"ServiceAccount"}, "imagePullSecrets": {"ServiceAccount"},
		"rules": {"Role", "ClusterRole"}, "roleRef": {"RoleBinding", "ClusterRoleBinding"}, "subjects": {"RoleBinding", "ClusterRoleBinding"},
		"podSelector": {"NetworkPolicy"}, "policyTypes": {"NetworkPolicy"}, "ingress": {"NetworkPolicy"}, "egress": {"NetworkPolicy"},
	}
)

// Fields lists what an expression can read, in the order of the model. The path
// of a field in a list has [] after the list.
func Fields() []Field { return fields(reflect.TypeFor[Object](), "object", nil) }

func fields(structure reflect.Type, path string, kinds []string) []Field {
	var result []Field
	for index := range structure.NumField() {
		field := structure.Field(index)
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		item := Field{Path: path + "." + name, Help: field.Tag.Get("help"), Kinds: kinds}
		if path == "object" {
			item.Kinds = fieldKinds[name]
		}
		kind := field.Type
		if kind.Kind() == reflect.Pointer {
			kind = kind.Elem()
		}
		switch kind.Kind() {
		case reflect.Struct:
			item.Type = "object"
		case reflect.Slice:
			if kind.Elem().Kind() == reflect.Struct {
				item.Type = "list of objects"
			} else {
				item.Type = "list of text"
			}
		case reflect.Map:
			item.Type = "map of text"
		case reflect.Bool:
			item.Type = "true or false"
		case reflect.String:
			item.Type = "text"
		default:
			item.Type = "number"
		}
		result = append(result, item)
		if kind.Kind() == reflect.Struct {
			result = append(result, fields(kind, item.Path, item.Kinds)...)
		} else if kind.Kind() == reflect.Slice && kind.Elem().Kind() == reflect.Struct {
			result = append(result, fields(kind.Elem(), item.Path+"[]", item.Kinds)...)
		}
	}
	return result
}
