// Package machine renders scan results for other programs.
package machine

import (
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/version"
)

// SchemaVersion changes its major number when a field is removed or changes
// meaning. New optional fields do not change it.
const SchemaVersion = "1.0"

type document struct {
	SchemaVersion string                    `json:"schemaVersion"`
	Tool          tool                      `json:"tool"`
	Cluster       *cluster                  `json:"cluster,omitempty"`
	Summary       summary                   `json:"summary"`
	Coverage      []domain.CategoryCoverage `json:"coverage,omitempty"`
	Gaps          []domain.CollectionGap    `json:"collectionGaps,omitempty"`
	Findings      []domain.Finding          `json:"findings"`
	Workloads     []domain.WorkloadRisk     `json:"workloads,omitempty"`
	Network       *domain.NetworkGraph      `json:"network,omitempty"`
	Images        *domain.ImageScan         `json:"images,omitempty"`
	Code          *domain.CodeScan          `json:"code,omitempty"`
	Insights      *domain.InsightReport     `json:"insights,omitempty"`
}

type tool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type cluster struct {
	Name       string    `json:"name,omitempty"`
	Context    string    `json:"context,omitempty"`
	Namespaces []string  `json:"namespaceScope,omitempty"`
	StartedAt  time.Time `json:"startedAt"`
	EndedAt    time.Time `json:"endedAt"`
}

type summary struct {
	Findings        map[domain.Severity]int `json:"findings,omitempty"`
	Vulnerabilities map[domain.Severity]int `json:"vulnerabilities,omitempty"`
	Code            map[domain.Severity]int `json:"code,omitempty"`
}

// JSON writes the complete result. A module that did not run is absent.
type JSON struct{}

func (JSON) Render(writer io.Writer, result domain.ScanResult) error {
	output := document{
		SchemaVersion: SchemaVersion, Tool: tool{Name: "kubehunt", Version: version.Version},
		Coverage: result.Coverage, Gaps: result.State.Gaps, Findings: result.Findings, Workloads: result.Workloads,
		Network: result.Network, Images: result.Images, Code: result.Code, Insights: result.Insights,
	}
	if output.Findings == nil {
		output.Findings = []domain.Finding{}
	}
	if metadata := result.State.Cluster; !metadata.StartedAt.IsZero() {
		output.Cluster = &cluster{Name: metadata.Name, Context: metadata.Context, Namespaces: metadata.NamespaceScope, StartedAt: metadata.StartedAt, EndedAt: metadata.EndedAt}
		output.Summary.Findings = map[domain.Severity]int{}
		for _, finding := range result.Findings {
			output.Summary.Findings[finding.Severity]++
		}
	}
	if result.Images != nil {
		output.Summary.Vulnerabilities = map[domain.Severity]int{}
		for _, image := range result.Images.Images {
			for _, vulnerability := range image.Vulnerabilities {
				output.Summary.Vulnerabilities[vulnerability.Severity]++
			}
		}
	}
	if result.Code != nil {
		output.Summary.Code = map[domain.Severity]int{}
		for _, finding := range result.Code.Findings {
			output.Summary.Code[finding.Severity]++
		}
	}
	encoder := json.NewEncoder(writer)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(output); err != nil {
		return fmt.Errorf("render JSON report: %w", err)
	}
	return nil
}
