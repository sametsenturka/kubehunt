package history

import (
	"encoding/json"
	"fmt"
	"slices"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/ownership"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// Findings returns the findings of a stored result with their lasting IDs, the
// most severe first.
func Findings(cluster string, result domain.ScanResult) []store.Finding {
	found := observe(result, ownership.New(result.State, ownership.Settings{}))
	items := make([]store.Finding, len(found))
	for index := range items {
		items[index] = found[index].Finding
		items[index].ClusterID, items[index].ID = cluster, findingID(cluster, items[index].Key)
	}
	slices.SortStableFunc(items, func(left, right store.Finding) int {
		if order := right.SeverityRank - left.SeverityRank; order != 0 {
			return order
		}
		return right.Risk - left.Risk
	})
	return items
}

// Result turns findings back into a result, so that a report can show a part of
// a scan. The other parts of the result stay empty.
func Result(findings []store.Finding, root string) (domain.ScanResult, error) {
	var result domain.ScanResult
	images := map[string]int{}
	for _, item := range findings {
		var err error
		switch item.Source {
		case store.SourceVulnerability:
			var details VulnerabilityDetails
			err = json.Unmarshal(item.Payload, &details)
			if result.Images == nil {
				result.Images = &domain.ImageScan{}
			}
			position, known := images[details.Image]
			if !known {
				position = len(result.Images.Images)
				images[details.Image] = position
				result.Images.Images = append(result.Images.Images, domain.ImageReport{Reference: details.Image, Digest: details.Digest, Workloads: details.Workloads})
			}
			image := &result.Images.Images[position]
			image.Vulnerabilities = append(image.Vulnerabilities, details.Vulnerability)
		case store.SourceCode:
			var finding domain.CodeFinding
			err = json.Unmarshal(item.Payload, &finding)
			if result.Code == nil {
				result.Code = &domain.CodeScan{Root: root}
			}
			result.Code.Findings = append(result.Code.Findings, finding)
			result.Code.Files = len(result.Code.Findings)
		default:
			var finding domain.Finding
			err = json.Unmarshal(item.Payload, &finding)
			result.Findings = append(result.Findings, finding)
		}
		if err != nil {
			return domain.ScanResult{}, fmt.Errorf("read finding %s: %w", item.Rule, err)
		}
	}
	return result, nil
}

// Difference compares two scans of one cluster.
type Difference struct {
	Opened, Resolved, Continuing []store.Finding
	// Unchecked findings are missing in the newer scan, which did not prove
	// that they are gone.
	Unchecked []store.Finding
}

// Compare uses the same rules as the recording of a scan.
func Compare(cluster string, older, newer domain.ScanResult) Difference {
	var result Difference
	before := map[string]bool{}
	previous := Findings(cluster, older)
	for _, item := range previous {
		before[item.ID] = true
	}
	now := map[string]bool{}
	for _, item := range Findings(cluster, newer) {
		now[item.ID] = true
		if before[item.ID] {
			result.Continuing = append(result.Continuing, item)
		} else {
			result.Opened = append(result.Opened, item)
		}
	}
	facts := newEvidence(newer)
	for _, item := range previous {
		if now[item.ID] {
			continue
		}
		if facts.judge(item) == resolved {
			result.Resolved = append(result.Resolved, item)
		} else {
			result.Unchecked = append(result.Unchecked, item)
		}
	}
	return result
}
