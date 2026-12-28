package rules

import (
	"context"

	"github.com/sametsenturka/kubehunt/internal/domain"
)

const OWASPTaxonomyID = "owasp-kubernetes-top-10:2025"

type MappingType string

const (
	MappingPrimary MappingType = "primary"
	MappingRelated MappingType = "related"
)

type OWASPMapping struct {
	TaxonomyID string
	Category   domain.OWASPCategory
	Type       MappingType
	Rationale  string
}

// Domain describes how a rule maps to risk categories. Empty means DomainOWASP.
type Domain string

const (
	DomainOWASP Domain = "owasp"
	// DomainCloud marks cloud control-plane rules that need a CloudCategory and
	// may have zero primary OWASP mappings.
	DomainCloud Domain = "cloud"
)

type Metadata struct {
	ID              string
	Version         string
	Title           string
	Description     string
	DefaultSeverity domain.Severity
	OWASPMappings   []OWASPMapping
	// Techniques are the IDs of the MITRE ATT&CK techniques that a finding of the
	// rule makes easier.
	Techniques            []string
	AffectedResourceTypes []string
	RequiredCapabilities  []domain.CapabilityID
	Remediation           string
	// Domain is DomainOWASP (default when empty) or DomainCloud.
	Domain Domain
	// CloudCategory is required when Domain == DomainCloud (network, identity,
	// encryption, secrets-encryption, logging, lifecycle, policy, governance).
	CloudCategory string
	// Standards holds informational cross-reference tags such as
	// "security-hub:EKS.1". Authoritative compliance links live in frameworks.
	Standards []string
}

type Rule interface {
	Metadata() Metadata
	Evaluate(context.Context, domain.ClusterState) ([]domain.Finding, error)
	// Checked returns how many objects the rule applies to.
	Checked(domain.ClusterState) int
}
