package gate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/history"
	"github.com/sametsenturka/kubehunt/internal/report/machine"
	"github.com/sametsenturka/kubehunt/internal/store"
	"github.com/sametsenturka/kubehunt/internal/version"
)

const (
	baselineKind    = "kubehunt-baseline"
	baselineVersion = "1.0"
	maxInputBytes   = 1 << 30
)

// The modules of a scan.
const (
	moduleCluster = "cluster"
	moduleImages  = "images"
	moduleCode    = "code"
)

// Baseline is the accepted state. It has only what the gate needs, so it is
// small, and shows no evidence.
type Baseline struct {
	SchemaVersion string    `json:"schemaVersion"`
	Kind          string    `json:"kind"`
	Tool          string    `json:"tool"`
	CreatedAt     time.Time `json:"createdAt"`
	Modules       []string  `json:"modules"`
	Namespaces    []string  `json:"namespaceScope,omitempty"`
	Findings      []Known   `json:"findings"`
}

// Known is one accepted finding. The key stays the same while the problem does,
// also if its line moves.
type Known struct {
	Key    string `json:"key"`
	Rule   string `json:"rule"`
	Object string `json:"object"`
}

// Scan is a report with its findings.
type Scan struct {
	Result   domain.ScanResult
	Tool     string
	findings []store.Finding
}

// ReadScan loads a JSON report.
func ReadScan(reader io.Reader) (Scan, error) {
	result, tool, err := machine.Read(reader)
	if err != nil {
		return Scan{}, err
	}
	return Scan{Result: result, Tool: tool, findings: history.Findings("", result)}, nil
}

// Baseline accepts everything that the scan found.
func (scan Scan) Baseline(now time.Time) Baseline {
	result := Baseline{
		SchemaVersion: baselineVersion, Kind: baselineKind, Tool: cmpVersion(scan.Tool), CreatedAt: now.UTC().Truncate(time.Second),
		Modules: modules(scan.Result), Namespaces: scan.Result.State.Cluster.NamespaceScope, Findings: []Known{},
	}
	for _, item := range scan.findings {
		result.Findings = append(result.Findings, Known{Key: item.Key, Rule: item.Rule, Object: item.Object})
	}
	slices.SortFunc(result.Findings, func(left, right Known) int { return strings.Compare(left.Key, right.Key) })
	return result
}

func cmpVersion(tool string) string {
	if tool == "" {
		return version.Version
	}
	return tool
}

// Write renders the baseline as a file that a repository can keep.
func (baseline Baseline) Write(writer io.Writer) error {
	encoder := json.NewEncoder(writer)
	encoder.SetIndent("", " ")
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(baseline); err != nil {
		return fmt.Errorf("write the baseline: %w", err)
	}
	return nil
}

// ReadBaseline loads a baseline, or makes one from a JSON report.
func ReadBaseline(reader io.Reader, now time.Time) (Baseline, error) {
	data, err := io.ReadAll(io.LimitReader(reader, maxInputBytes))
	if err != nil {
		return Baseline{}, fmt.Errorf("read the baseline: %w", err)
	}
	var baseline Baseline
	if err := json.Unmarshal(data, &struct {
		Kind *string `json:"kind"`
	}{&baseline.Kind}); err != nil {
		return Baseline{}, fmt.Errorf("read the baseline: %w", err)
	}
	if baseline.Kind != baselineKind {
		scan, err := ReadScan(bytes.NewReader(data))
		if errors.Is(err, machine.ErrNotReport) {
			return Baseline{}, errors.New("this is neither a baseline nor a JSON report of KubeHunt")
		}
		if err != nil {
			return Baseline{}, err
		}
		return scan.Baseline(now), nil
	}
	if err := json.Unmarshal(data, &baseline); err != nil {
		return Baseline{}, fmt.Errorf("read the baseline: %w", err)
	}
	if major, _, _ := strings.Cut(baseline.SchemaVersion, "."); major != "1" {
		return Baseline{}, fmt.Errorf("this version of KubeHunt cannot read a baseline with the schema version %s", baseline.SchemaVersion)
	}
	return baseline, nil
}

func modules(result domain.ScanResult) []string {
	names := []string{}
	if !result.State.Cluster.StartedAt.IsZero() || len(result.Coverage) > 0 {
		names = append(names, moduleCluster)
	}
	if result.Images != nil {
		names = append(names, moduleImages)
	}
	if result.Code != nil {
		names = append(names, moduleCode)
	}
	return names
}
