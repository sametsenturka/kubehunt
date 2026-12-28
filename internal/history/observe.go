// Package history turns scan results into lasting findings. It decides when a
// finding is new, when it is fixed, and when a scan could not tell.
package history

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/entity"
	"github.com/sametsenturka/kubehunt/internal/ownership"
	"github.com/sametsenturka/kubehunt/internal/reach"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// The position of an item in a list changes when someone reorders the list, so
// it is not part of the identity of a finding.
var listPosition = regexp.MustCompile(`index=\d+,?`)

func key(parts ...string) string {
	data, _ := json.Marshal(parts) // A list of strings always encodes.
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:16])
}

// findingID stays the same for the same problem in the same cluster.
func findingID(cluster, key string) string {
	sum := sha256.Sum256([]byte(cluster + "\x00" + key))
	return hex.EncodeToString(sum[:12])
}

func locations(evidence []domain.Evidence) string {
	fields := make([]string, 0, len(evidence))
	for _, item := range evidence {
		fields = append(fields, listPosition.ReplaceAllString(item.Field, ""))
	}
	slices.Sort(fields)
	return strings.Join(slices.Compact(fields), "\n")
}

func pathNode(node domain.AttackPathNode) string {
	if node.Resource != nil {
		return store.ObjectName(node.Resource.Kind, node.Resource.Namespace, node.Resource.Name)
	}
	return node.Kind + "/" + node.Attributes["resource"] + node.Attributes["url"]
}

func payload(value any) json.RawMessage {
	data, err := json.Marshal(value)
	if err != nil {
		panic(fmt.Sprintf("encode finding: %v", err)) // Findings are plain data.
	}
	return data
}

func postureKey(rule string, resource domain.ResourceReference, evidence []domain.Evidence, path []domain.AttackPathStep) string {
	source, location := store.SourcePosture, locations(evidence)
	if len(path) > 0 {
		steps := []string{pathNode(path[0].From)}
		for _, step := range path {
			steps = append(steps, step.Relationship, pathNode(step.To))
		}
		source, location = store.SourcePath, strings.Join(steps, "\n")
	}
	return key(source, rule, store.ObjectName(resource.Kind, resource.Namespace, resource.Name), location)
}

// PathIDs returns the ID of an attack path in a cluster, and then the IDs of the
// findings that support it.
func PathIDs(cluster string, path domain.Finding) []string {
	ids := []string{findingID(cluster, postureKey(path.RuleID, path.Resource, path.Evidence, path.AttackPath))}
	for _, item := range path.SupportingFindings {
		ids = append(ids, findingID(cluster, postureKey(item.RuleID, item.Resource, item.Evidence, nil)))
	}
	return ids
}

// VulnerabilityDetails is the payload of a vulnerability finding.
type VulnerabilityDetails struct {
	domain.Vulnerability
	Image     string                     `json:"image"`
	Digest    string                     `json:"digest,omitempty"`
	Workloads []domain.ResourceReference `json:"workloads,omitempty"`
}

// observed is a finding with the results that it came from.
type observed struct {
	store.Finding
	posture   *domain.Finding
	workloads []domain.ResourceReference
}

// observe lists the findings of one scan. Results with the same identity are
// one finding with the evidence of all of them.
func observe(result domain.ScanResult, owners *ownership.Index) []observed {
	exposed := map[string]bool{}
	if result.Network != nil {
		for _, node := range result.Network.Nodes {
			exposed[node.ID] = node.PubliclyExposed()
		}
	}
	byKey := map[string]int{}
	var findings []observed
	add := func(item observed) (index int, added bool) {
		if index, found := byKey[item.Key]; found {
			return index, false
		}
		byKey[item.Key] = len(findings)
		findings = append(findings, item)
		return len(findings) - 1, true
	}

	for _, finding := range result.Findings {
		resource := finding.Resource
		item := store.Finding{
			Source: store.SourcePosture, Rule: finding.RuleID, Title: finding.Title, Severity: string(finding.Severity), Category: cmp.Or(finding.PrimaryOWASP.ID, finding.CloudCategory),
			Kind: resource.Kind, Namespace: resource.Namespace, Name: resource.Name, Object: store.ObjectName(resource.Kind, resource.Namespace, resource.Name),
			Team: owners.Of(resource).Team, Declared: owners.Declared(resource).Team, Exposed: exposed[reach.NodeID(resource)], Scope: result.State.Cluster.NamespaceScope,
		}
		if finding.RiskScore != nil {
			item.Risk = finding.RiskScore.Score
		}
		if len(finding.AttackPath) > 0 {
			item.Source = store.SourcePath
		}
		item.Key = postureKey(finding.RuleID, resource, finding.Evidence, finding.AttackPath)
		copied := finding
		copied.Evidence = slices.Clone(finding.Evidence)
		index, added := add(observed{Finding: item, posture: &copied})
		if added {
			continue
		}
		merged := findings[index].posture
		for _, evidence := range finding.Evidence {
			if !slices.Contains(merged.Evidence, evidence) {
				merged.Evidence = append(merged.Evidence, evidence)
			}
		}
		if finding.Severity.Rank() > merged.Severity.Rank() {
			merged.Severity, findings[index].Severity = finding.Severity, string(finding.Severity)
		}
		findings[index].Risk = max(findings[index].Risk, item.Risk)
	}
	for index := range findings {
		findings[index].Payload = payload(findings[index].posture)
	}

	if result.Images != nil {
		observeImages(result, owners, exposed, add)
	}
	if result.Code != nil {
		for _, finding := range result.Code.Findings {
			_, _ = add(observed{Finding: store.Finding{
				Key: key(store.SourceCode, finding.RuleID, finding.Fingerprint), Source: store.SourceCode, Rule: finding.RuleID, Title: finding.Title,
				Severity: string(finding.Severity), Category: finding.CWE, Kind: "File", Name: finding.Path, Object: finding.Path,
				Risk: severityRisk(finding.Severity), Scope: []string{result.Code.Root}, Payload: payload(finding),
			}})
		}
	}
	for index := range findings {
		if result.State.Cloud != nil {
			findings[index].Provider = result.State.Cloud.Provider
			findings[index].CloudAccount = result.State.Cloud.ScopeID
			findings[index].Region = result.State.Cloud.Region
			findings[index].CloudPlatform = result.State.Cloud.Platform
		}
		findings[index].SeverityRank = domain.Severity(findings[index].Severity).Rank()
		findings[index].State = store.StateOpen
	}
	return findings
}

// severityRisk orders code findings next to scored findings. Nothing in a source
// tree says how exposed the code is, so the severity is the only input.
func severityRisk(severity domain.Severity) int {
	return map[domain.Severity]int{domain.SeverityCritical: 50, domain.SeverityHigh: 35, domain.SeverityMedium: 20, domain.SeverityLow: 8}[severity]
}

// observeImages reports a vulnerability once per namespace that runs the image,
// because each namespace can have another owner.
func observeImages(result domain.ScanResult, owners *ownership.Index, exposed map[string]bool, add func(observed) (int, bool)) {
	images := slices.Clone(result.Images.Images)
	slices.SortStableFunc(images, func(left, right domain.ImageReport) int { return cmp.Compare(left.Reference, right.Reference) })
	for _, image := range images {
		byNamespace := map[string][]domain.ResourceReference{}
		for _, workload := range image.Workloads {
			byNamespace[workload.Namespace] = append(byNamespace[workload.Namespace], workload)
		}
		if len(image.Workloads) == 0 {
			// An image that was scanned by itself runs nowhere yet.
			byNamespace[""] = nil
		}
		name := domain.Repository(image.Reference)
		for namespace, workloads := range byNamespace {
			public := false
			team := owners.OfImage(domain.ResourceReference{Kind: entity.KindImage, Namespace: namespace, Name: name}, workloads).Team
			for _, workload := range workloads {
				public = public || exposed[reach.NodeID(workload)]
			}
			for _, item := range image.Vulnerabilities {
				risk := item.Priority
				if public {
					risk += 10
				}
				_, _ = add(observed{workloads: workloads, Finding: store.Finding{
					Key: key(store.SourceVulnerability, item.ID, namespace, name, item.Package, item.Path), Source: store.SourceVulnerability, Rule: item.ID,
					Title: cmp.Or(item.Summary, item.ID+" in "+item.Package), Severity: string(item.Severity), Category: item.Ecosystem,
					Kind: "Image", Namespace: namespace, Name: name, Object: name, Team: team, Risk: min(risk, 100), Exposed: public,
					Image: image.Reference, Package: item.Package, FixAvailable: item.FixedVersion != "", KnownExploited: item.KnownExploited, CVSS: item.CVSS, EPSS: item.EPSS,
					Scope: result.State.Cluster.NamespaceScope, Payload: payload(VulnerabilityDetails{item, image.Reference, image.Digest, workloads}),
				}})
			}
		}
	}
}
