package domain

type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
	// SeverityUnknown is used for advisories that publish no severity.
	SeverityUnknown Severity = "unknown"
)

func (severity Severity) Rank() int {
	switch severity {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

type CapabilityID string

const (
	CapabilityPodsList                             CapabilityID = "kubernetes.core.pods.list"
	CapabilityWorkloadTemplatesList                CapabilityID = "kubernetes.apps.workload_templates.list"
	CapabilityRolesList                            CapabilityID = "kubernetes.rbac.roles.list"
	CapabilityClusterRolesList                     CapabilityID = "kubernetes.rbac.clusterroles.list"
	CapabilityRoleBindingsList                     CapabilityID = "kubernetes.rbac.rolebindings.list"
	CapabilityClusterRoleBindingsList              CapabilityID = "kubernetes.rbac.clusterrolebindings.list"
	CapabilityNamespacesList                       CapabilityID = "kubernetes.core.namespaces.list"
	CapabilityServicesList                         CapabilityID = "kubernetes.networking.services.list"
	CapabilityServiceAccountsList                  CapabilityID = "kubernetes.core.serviceaccounts.list"
	CapabilityIngressesList                        CapabilityID = "kubernetes.networking.ingresses.list"
	CapabilityNetworkPoliciesList                  CapabilityID = "kubernetes.networking.networkpolicies.list"
	CapabilityClusterEndpointObserve               CapabilityID = "kubernetes.cluster.endpoint.observe"
	CapabilityClusterComponentConfigurationObserve CapabilityID = "kubernetes.cluster.components.pod_configuration.observe"
	CapabilityValidatingAdmissionPoliciesList      CapabilityID = "kubernetes.admission.validatingadmissionpolicies.list"
	CapabilityValidatingAdmissionBindingsList      CapabilityID = "kubernetes.admission.validatingadmissionpolicybindings.list"
	CapabilityValidatingWebhookConfigurationsList  CapabilityID = "kubernetes.admission.validatingwebhookconfigurations.list"
)

type ResourceReference struct {
	APIVersion string `json:"apiVersion,omitempty"`
	Kind       string `json:"kind"`
	Namespace  string `json:"namespace,omitempty"`
	Name       string `json:"name"`
	UID        string `json:"uid,omitempty"`
}

type Evidence struct {
	Field   string `json:"field,omitempty"`
	Value   string `json:"value,omitempty"`
	Message string `json:"message,omitempty"`
}

type OWASPCategory struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	Title   string `json:"title"`
}

type RiskScore struct {
	Score   int          `json:"score"`
	Model   string       `json:"model"`
	Factors []RiskFactor `json:"factors,omitempty"`
}

// AttackPathNode is a report-safe projection of a graph node. Resource is nil
// for abstract authorization targets such as API resources.
type AttackPathNode struct {
	ID         string             `json:"id"`
	Type       string             `json:"type"`
	Kind       string             `json:"kind"`
	Resource   *ResourceReference `json:"resource,omitempty"`
	Attributes map[string]string  `json:"attributes,omitempty"`
}

type AttackPathStep struct {
	EdgeID       string         `json:"edgeId"`
	From         AttackPathNode `json:"from"`
	Relationship string         `json:"relationship"`
	To           AttackPathNode `json:"to"`
	Confidence   string         `json:"confidence"`
	Evidence     []Evidence     `json:"evidence,omitempty"`
}

// SupportingFinding is deliberately non-recursive: it carries the facts used
// by a correlation without embedding another complete Finding.
type SupportingFinding struct {
	Fingerprint  string            `json:"fingerprint,omitempty"`
	RuleID       string            `json:"ruleId"`
	Title        string            `json:"title"`
	Severity     Severity          `json:"severity"`
	Resource     ResourceReference `json:"resource"`
	Evidence     []Evidence        `json:"evidence,omitempty"`
	PrimaryOWASP OWASPCategory     `json:"primaryOWASP"`
}

type Finding struct {
	Fingerprint        string              `json:"fingerprint,omitempty"`
	RuleID             string              `json:"ruleId"`
	Title              string              `json:"title"`
	Severity           Severity            `json:"severity"`
	Resource           ResourceReference   `json:"resource"`
	Namespace          string              `json:"namespace,omitempty"`
	Evidence           []Evidence          `json:"evidence,omitempty"`
	Description        string              `json:"description"`
	Remediation        string              `json:"remediation"`
	PrimaryOWASP       OWASPCategory       `json:"primaryOWASP"`
	RelatedOWASP       []OWASPCategory     `json:"relatedOWASP,omitempty"`
	RiskScore          *RiskScore          `json:"riskScore,omitempty"`
	AttackPath         []AttackPathStep    `json:"attackPath,omitempty"`
	AffectedResources  []ResourceReference `json:"affectedResources,omitempty"`
	SupportingFindings []SupportingFinding `json:"supportingFindings,omitempty"`
	// ResourceLabel is a short human display name for resources whose canonical
	// Name is a long ARN. It is stored inside the finding payload JSON only.
	ResourceLabel string `json:"resourceLabel,omitempty"`
	// CloudCategory is set on DomainCloud findings that have no primary OWASP
	// category (network, identity, governance, ...).
	CloudCategory string `json:"cloudCategory,omitempty"`
}
