package entity

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/inventory"
	"github.com/sametsenturka/kubehunt/internal/ownership"
	"github.com/sametsenturka/kubehunt/internal/profile"
	"github.com/sametsenturka/kubehunt/internal/rules"
	"github.com/sametsenturka/kubehunt/internal/rules/catalog"
	workloadtarget "github.com/sametsenturka/kubehunt/internal/rules/workload"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// Kinds of entities that are not Kubernetes workloads.
const (
	KindNamespace      = "Namespace"
	KindServiceAccount = "ServiceAccount"
	KindUser           = "User"
	KindGroup          = "Group"
	KindImage          = "Image"
	KindNode           = "Node"
	KindCluster        = "Cluster"
	KindService        = "Service"
	KindIngress        = "Ingress"
	KindRole           = "Role"
	KindClusterRole    = "ClusterRole"
)

// Signals that an entity is critical.
const (
	SignalExposed    = "exposed"
	SignalAdmin      = "admin"
	SignalSecrets    = "secrets"
	SignalDependency = "dependency"
	SignalProduction = "production"
)

const (
	// enoughSignals is how many reasons a suggestion needs.
	enoughSignals = 2
	// manyClients is how many workloads can use a service that is no special one.
	manyClients = 5

	escapeTechnique = "T1611"
)

var (
	workloadKinds   = []string{"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "Pod"}
	identityKinds   = []string{KindServiceAccount, KindUser, KindGroup}
	productionNames = []string{"prod", "production", "prd", "live"}
)

// Kinds lists every kind of entity.
func Kinds() []string {
	return slices.Concat(workloadKinds, identityKinds, []string{KindNamespace, KindImage, KindNode, KindService, KindIngress, KindRole, KindClusterRole, KindCluster})
}

// OwnedKinds lists the kinds that should have an owner. Nodes, roles, users, and
// groups often belong to the whole cluster.
func OwnedKinds() []string {
	return slices.Concat(workloadKinds, []string{KindNamespace, KindService, KindIngress, KindServiceAccount, KindImage})
}

// Groups of kinds. A namespace adds up everything in it, so next to a workload
// it always looks worse.
const (
	GroupWorkloads  = "workloads"
	GroupIdentities = "identities"
	GroupNamespaces = "namespaces"
	GroupImages     = "images"
	GroupNodes      = "nodes"
	GroupServices   = "services"
	GroupEntries    = "entry-points"
	GroupRoles      = "roles"
	GroupClusters   = "clusters"
)

var groupKinds = map[string][]string{
	GroupWorkloads: workloadKinds, GroupIdentities: identityKinds, GroupNamespaces: {KindNamespace}, GroupImages: {KindImage}, GroupNodes: {KindNode},
	GroupServices: {KindService}, GroupEntries: {KindIngress}, GroupRoles: {KindRole, KindClusterRole}, GroupClusters: {KindCluster},
}

// KindsOf returns the kinds of a group, or nil for an unknown one.
func KindsOf(group string) []string { return groupKinds[group] }

// GroupOf returns the group of a kind.
func GroupOf(kind string) string {
	for group, kinds := range groupKinds {
		if slices.Contains(kinds, kind) {
			return group
		}
	}
	return GroupWorkloads
}

// Candidate reports whether a person should decide if an entity is critical.
func Candidate(item store.Entity) bool {
	return !item.Critical() && item.Mark == "" && len(item.Signals) >= enoughSignals
}

// Index holds the entities of one scan.
type Index struct {
	state    domain.ClusterState
	entities map[string]*store.Entity
	// owners leads from a managed Pod to its controller.
	owners map[string]domain.ResourceReference
	nodes  map[string][]string
	escape map[string]bool
	// relations connect the entities.
	relations map[store.Relation]bool
}

func objectOf(resource domain.ResourceReference) string {
	return store.ObjectName(resource.Kind, resource.Namespace, resource.Name)
}

func (index *Index) get(kind, namespace, name string) *store.Entity {
	object := store.ObjectName(kind, namespace, name)
	item := index.entities[object]
	if item == nil {
		item = &store.Entity{Object: object, Kind: kind, Namespace: namespace, Name: name}
		index.entities[object] = item
	}
	return item
}

// New lists the entities of a scan.
func New(result domain.ScanResult, owners *ownership.Index) *Index {
	state := result.State
	index := &Index{state: state, entities: map[string]*store.Entity{}, owners: map[string]domain.ResourceReference{}, nodes: map[string][]string{}, escape: map[string]bool{}, relations: map[store.Relation]bool{}}
	known := map[string]domain.Metadata{}
	remember := func(kind string, metadata domain.Metadata) {
		metadata.Labels, metadata.Annotations = shown(metadata.Labels), shown(metadata.Annotations)
		known[store.ObjectName(kind, metadata.Namespace, metadata.Name)] = metadata
	}
	index.get(KindCluster, "", cmp.Or(state.Cluster.Name, state.Cluster.Context, "cluster"))
	for _, item := range state.Namespaces {
		remember(KindNamespace, item.Metadata)
		index.get(KindNamespace, "", item.Metadata.Name)
	}
	for _, item := range state.ServiceAccounts {
		remember(KindServiceAccount, item.Metadata)
		index.get(KindServiceAccount, item.Metadata.Namespace, item.Metadata.Name)
	}
	for _, item := range state.Services {
		remember(KindService, item.Metadata)
		index.get(KindService, item.Metadata.Namespace, item.Metadata.Name)
	}
	for _, item := range state.Ingresses {
		remember(KindIngress, item.Metadata)
		index.get(KindIngress, item.Metadata.Namespace, item.Metadata.Name)
	}
	for kind, items := range map[string][]domain.Role{KindRole: state.Roles, KindClusterRole: state.ClusterRoles} {
		for _, item := range items {
			remember(kind, item.Metadata)
			index.get(kind, item.Metadata.Namespace, item.Metadata.Name)
		}
	}
	for kind, items := range map[string][]domain.Workload{"Deployment": state.Deployments, "StatefulSet": state.StatefulSets, "DaemonSet": state.DaemonSets, "ReplicaSet": state.ReplicaSets, "Job": state.Jobs, "CronJob": state.CronJobs} {
		for _, item := range items {
			remember(kind, item.Metadata)
		}
	}
	for _, pod := range state.Pods {
		remember("Pod", pod.Metadata)
		object := store.ObjectName("Pod", pod.Metadata.Namespace, pod.Metadata.Name)
		if owner, managed := workloadtarget.Owner(pod, state); managed {
			index.owners[object] = owner
			object = objectOf(owner)
		}
		if node := pod.Spec.NodeName; node != "" {
			index.get(KindNode, "", node)
			if !slices.Contains(index.nodes[object], node) {
				index.nodes[object] = append(index.nodes[object], node)
			}
		}
	}
	for _, identity := range profile.Identities(state) {
		item := index.get(identity.Subject.Kind, identity.Subject.Namespace, identity.Subject.Name)
		item.Signals = identitySignals(&identity)
	}
	served := index.served()
	users := map[string][]domain.ResourceReference{}
	for _, workload := range profile.Workloads(state, result.Network) {
		item := index.get(workload.Resource.Kind, workload.Resource.Namespace, workload.Resource.Name)
		item.Exposed = workload.Network != nil && workload.Network.PubliclyExposed()
		if workload.Network != nil {
			item.Reachable = &workload.ReachableWorkloads
		}
		if item.Exposed {
			item.Signals = append(item.Signals, store.Signal{Name: SignalExposed, Detail: "It can be reached from outside the cluster through " + publicEntry(workload.Network) + "."})
		}
		if workload.Identity != nil {
			item.Signals = append(item.Signals, identitySignals(workload.Identity)...)
		}
		if service := served[item.Object]; service != "" && workload.ReachedByWorkloads > manyClients {
			item.Signals = append(item.Signals, store.Signal{Name: SignalDependency, Detail: fmt.Sprintf("%d workloads can connect to it through the service %s.", workload.ReachedByWorkloads, service)})
		}
		for _, name := range workload.Images {
			image := index.get(KindImage, item.Namespace, domain.Repository(name))
			image.Exposed = image.Exposed || item.Exposed
			users[image.Object] = append(users[image.Object], workload.Resource)
			index.relate(item.Object, store.RelationUses, image.Object, name)
		}
	}
	index.connect()
	for object, item := range index.entities {
		if metadata, found := known[object]; found {
			item.UID, item.Labels, item.Annotations = metadata.UID, metadata.Labels, metadata.Annotations
		}
		own(item, owners, users[object])
	}
	index.coverage(result)
	return index
}

// own fills in what the owners, the labels, and the ownership table say. An
// image has no labels, so the workloads that use it stand for them.
func own(item *store.Entity, owners *ownership.Index, users []domain.ResourceReference) {
	resource := domain.ResourceReference{Kind: item.Kind, Namespace: item.Namespace, Name: item.Name}
	owner := owners.Of(resource)
	if item.Kind == KindImage {
		owner = owners.OfImage(resource, users)
	}
	item.Declared = owners.Declared(resource)
	item.Team, item.TeamSource = owner.Team, string(owner.Source)
	environment, criticality := owners.Environment(resource), owners.Criticality(resource)
	item.Environment, item.EnvironmentSource = environment.Text, string(environment.Source)
	item.Criticality, item.CriticalitySource = criticality.Text, string(criticality.Source)
	item.Labeled = slices.Contains(ownership.Criticalities[:2], criticality.Text)
	item.Signals = slices.DeleteFunc(item.Signals, func(signal store.Signal) bool { return signal.Name == SignalProduction })
	if slices.Contains(productionNames, strings.ToLower(environment.Text)) && item.Kind != KindImage {
		from := map[ownership.Source]string{ownership.SourceWorkload: "A label says", ownership.SourceNamespace: "A label of its namespace says", ownership.SourceTable: "The ownership table says"}[environment.Source]
		item.Signals = append(item.Signals, store.Signal{Name: SignalProduction, Detail: fmt.Sprintf("%s that its environment is %s.", from, environment.Text)})
	}
}

func (index *Index) relate(from, kind, to, detail string) {
	if index.entities[from] != nil && index.entities[to] != nil {
		index.relations[store.Relation{From: from, Type: kind, To: to, Detail: detail}] = true
	}
}

// connect adds the relations that do not come from the images.
func (index *Index) connect() {
	for _, target := range workloadtarget.Targets(index.state) {
		object := objectOf(target.Ref)
		index.relate(object, store.RelationRunsAs, store.ObjectName(KindServiceAccount, target.Ref.Namespace, cmp.Or(target.Spec.ServiceAccountName, "default")), "")
		for _, node := range index.nodes[object] {
			index.relate(object, store.RelationRunsOn, store.ObjectName(KindNode, "", node), "")
		}
		for _, service := range index.state.Services {
			if selects(service, target) {
				index.relate(store.ObjectName(KindService, service.Metadata.Namespace, service.Metadata.Name), store.RelationServes, object, "")
			}
		}
	}
	for _, item := range index.state.Ingresses {
		from := store.ObjectName(KindIngress, item.Metadata.Namespace, item.Metadata.Name)
		if item.DefaultBackend != nil {
			index.relate(from, store.RelationRoutes, store.ObjectName(KindService, item.Metadata.Namespace, item.DefaultBackend.ServiceName), "")
		}
		for _, rule := range item.Rules {
			for _, path := range rule.Paths {
				index.relate(from, store.RelationRoutes, store.ObjectName(KindService, item.Metadata.Namespace, path.Backend.ServiceName), rule.Host+path.Path)
			}
		}
	}
	for kind, items := range map[string][]domain.RoleBinding{"RoleBinding": index.state.RoleBindings, "ClusterRoleBinding": index.state.ClusterRoleBindings} {
		for _, item := range items {
			role := store.ObjectName(item.RoleRef.Kind, map[bool]string{true: item.Metadata.Namespace}[item.RoleRef.Kind == KindRole], item.RoleRef.Name)
			for _, subject := range item.Subjects {
				namespace := ""
				if subject.Kind == KindServiceAccount {
					namespace = cmp.Or(subject.Namespace, item.Metadata.Namespace)
				}
				index.relate(store.ObjectName(subject.Kind, namespace, subject.Name), store.RelationGranted, role, kind+" "+item.Metadata.Name)
			}
		}
	}
}

func identitySignals(identity *profile.Identity) []store.Signal {
	var signals []store.Signal
	subject := "The " + map[string]string{KindServiceAccount: "service account", KindUser: "user", KindGroup: "group"}[identity.Subject.Kind] + " " + identity.Subject.DisplayName()
	if identity.Admin {
		signals = append(signals, store.Signal{Name: SignalAdmin, Detail: subject + " has a role that allows everything."})
	}
	if identity.SecretRead {
		signals = append(signals, store.Signal{Name: SignalSecrets, Detail: subject + " can read Secrets."})
	}
	return signals
}

func publicEntry(node *domain.NetworkNode) string {
	for _, exposure := range node.Exposures {
		if exposure.Public() {
			return exposure.Via
		}
	}
	return "an unknown entry point"
}

func selects(service domain.Service, target workloadtarget.Target) bool {
	if service.Metadata.Namespace != target.Ref.Namespace || len(service.Selector) == 0 {
		return false
	}
	return domain.LabelSelector{MatchLabels: service.Selector}.Matches(target.Labels)
}

// served returns the name of a service in front of each workload.
func (index *Index) served() map[string]string {
	result := map[string]string{}
	for _, target := range workloadtarget.Targets(index.state) {
		for _, service := range index.state.Services {
			if selects(service, target) {
				result[objectOf(target.Ref)] = service.Metadata.Name
				break
			}
		}
	}
	return result
}

// coverage notes what the scan could not check about each entity.
func (index *Index) coverage(result domain.ScanResult) {
	facts := map[string]rules.Metadata{}
	for _, rule := range catalog.Rules() {
		metadata := rule.Metadata()
		facts[metadata.ID] = metadata
		index.escape[metadata.ID] = slices.Contains(metadata.Techniques, escapeTechnique)
	}
	byKind := map[string][]string{}
	for _, category := range result.Coverage {
		for _, rule := range category.Rules {
			if rule.Status == domain.CoverageEvaluated {
				continue
			}
			text := strings.TrimPrefix(rule.RuleID, "KSCAN-") + ": " + cmp.Or(rule.Reason, "the scan could not read everything")
			for _, kind := range Kinds() {
				if concerns(kind, facts[rule.RuleID], index.escape[rule.RuleID]) {
					byKind[kind] = append(byKind[kind], text)
				}
			}
		}
	}
	for _, item := range index.entities {
		item.Missing = slices.Clone(byKind[item.Kind])
	}
	if result.Images == nil {
		return
	}
	for _, image := range result.Images.Images {
		reasons := slices.Clone(image.NotAssessed)
		if image.Error != "" {
			reasons = append(reasons, image.Error)
		}
		if len(reasons) == 0 {
			continue
		}
		text := "Image " + image.Reference + ": " + strings.Join(reasons, " ")
		for _, workload := range image.Workloads {
			for _, object := range []string{objectOf(index.resolve(workload)), store.ObjectName(KindImage, workload.Namespace, domain.Repository(image.Reference)), store.ObjectName(KindNamespace, "", workload.Namespace)} {
				if item := index.entities[object]; item != nil && !slices.Contains(item.Missing, text) {
					item.Missing = append(item.Missing, text)
				}
			}
		}
	}
}

// concerns says if a rule can find something that counts on a kind of entity.
func concerns(kind string, rule rules.Metadata, escape bool) bool {
	affects := func(kinds ...string) bool {
		return slices.ContainsFunc(rule.AffectedResourceTypes, func(affected string) bool { return slices.Contains(kinds, affected) })
	}
	switch {
	case slices.Contains(workloadKinds, kind):
		return affects(kind)
	case slices.Contains(identityKinds, kind):
		return affects(kind, "RoleBinding", "ClusterRoleBinding")
	case kind == KindNamespace:
		return affects(workloadKinds...) || affects(KindNamespace, KindServiceAccount, "Role", "RoleBinding", "Service", "Ingress", "NetworkPolicy")
	case kind == KindNode:
		return escape && affects(workloadKinds...)
	}
	return affects(kind)
}

func (index *Index) resolve(resource domain.ResourceReference) domain.ResourceReference {
	if owner, managed := index.owners[objectOf(resource)]; managed {
		return owner
	}
	return resource
}

// links collects the entities that a finding counts on.
type links struct {
	*Index
	objects []string
}

func (links *links) add(resource domain.ResourceReference) {
	resource = links.resolve(resource)
	if resource.Name == "" || !slices.Contains(Kinds(), resource.Kind) {
		return
	}
	if object := links.get(resource.Kind, resource.Namespace, resource.Name).Object; !slices.Contains(links.objects, object) {
		links.objects = append(links.objects, object)
	}
}

func (links *links) namespace(name string) {
	if name != "" {
		links.add(domain.ResourceReference{Kind: KindNamespace, Name: name})
	}
}

// Finding returns the entities that a posture finding or an attack path counts
// on: its own object, the subject of a role, every step of a path, the namespace,
// and the nodes that a workload could break out to.
func (index *Index) Finding(finding domain.Finding) []string {
	links := &links{Index: index}
	links.add(finding.Resource)
	links.namespace(finding.Resource.Namespace)
	for _, evidence := range finding.Evidence {
		if subject, found := subjectOf(evidence); found {
			links.add(subject)
		}
	}
	for _, step := range finding.AttackPath {
		for _, node := range []domain.AttackPathNode{step.From, step.To} {
			if node.Resource != nil {
				links.add(*node.Resource)
				links.namespace(node.Resource.Namespace)
			}
		}
	}
	if index.escape[finding.RuleID] {
		for _, node := range index.nodes[objectOf(index.resolve(finding.Resource))] {
			links.add(domain.ResourceReference{Kind: KindNode, Name: node})
		}
	}
	return links.objects
}

// subjectOf reads the subject of a role binding from the evidence of a finding.
func subjectOf(evidence domain.Evidence) (domain.ResourceReference, bool) {
	text, found := strings.CutPrefix(evidence.Field, "subjects[kind=")
	kind, name, named := strings.Cut(strings.TrimSuffix(text, "]"), ",name=")
	if !found || !named {
		return domain.ResourceReference{}, false
	}
	subject := domain.ResourceReference{Kind: kind, Name: name}
	if parts := strings.SplitN(evidence.Value, "/", 4); kind == KindServiceAccount && len(parts) == 4 && parts[1] == kind {
		subject.Namespace = parts[2]
	}
	return subject, true
}

// Image returns the entities that a vulnerability counts on.
func (index *Index) Image(namespace, repository string, workloads []domain.ResourceReference) []string {
	links := &links{Index: index}
	links.add(domain.ResourceReference{Kind: KindImage, Namespace: namespace, Name: repository})
	for _, workload := range workloads {
		links.add(workload)
	}
	links.namespace(namespace)
	return links.objects
}

// Save stores the entities and returns their IDs by object.
func (index *Index) Save(tx *store.Tx, cluster string) (map[string]int64, error) {
	known, err := tx.Entities(store.EntityFilter{Access: store.Everything, Cluster: cluster})
	if err != nil {
		return nil, err
	}
	ids := make(map[string]int64, len(index.entities))
	for _, object := range slices.Sorted(maps.Keys(index.entities)) {
		item := *index.entities[object]
		item.ClusterID = cluster
		if ids[object], err = tx.SaveEntity(item); err != nil {
			return nil, err
		}
	}
	for _, item := range known {
		if _, seen := ids[item.Object]; seen || !item.GoneAt.IsZero() || !inventory.Complete(index.state, item.Kind, item.Namespace) {
			continue
		}
		if err := tx.LoseEntity(item.ID); err != nil {
			return nil, err
		}
	}
	return ids, tx.SaveRelations(cluster, ids, slices.Collect(maps.Keys(index.relations)))
}

// SaveScores stores the scores of a cluster for today.
func SaveScores(tx *store.Tx, cluster string) error {
	filter := store.EntityFilter{Access: store.Everything, Cluster: cluster}
	items, err := tx.Entities(filter)
	if err != nil {
		return err
	}
	findings, err := tx.EntityFindings(filter)
	if err != nil {
		return err
	}
	for _, item := range items {
		if !item.GoneAt.IsZero() {
			continue
		}
		score := Calculate(findings[item.ID], item.Critical())
		if err := tx.SaveEntityScore(item.ID, store.EntityScore{Score: score.Value, Partial: len(item.Missing) > 0, Model: Model}); err != nil {
			return err
		}
	}
	return nil
}
