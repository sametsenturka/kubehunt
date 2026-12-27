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
}

type Rule interface {
	Metadata() Metadata
	Evaluate(context.Context, domain.ClusterState) ([]domain.Finding, error)
	// Checked returns how many objects the rule applies to.
	Checked(domain.ClusterState) int
}
