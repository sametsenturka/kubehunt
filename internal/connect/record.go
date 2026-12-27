package connect

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/history"
	"github.com/sametsenturka/kubehunt/internal/store"
	"github.com/sametsenturka/kubehunt/internal/version"
)

// Events that are no change of a finding.
const (
	eventSnapshot = "snapshot"
	eventTest     = "connection_test"
)

const testObject = "Deployment/kubehunt/connection-test"

// Record is what a SIEM gets about a finding. The names are the same in every
// system, so a search can move from one to another.
type Record struct {
	// EventID is the same for every attempt, so the target can drop a copy.
	EventID string `json:"event_id"`
	Event   string `json:"event"`
	// Before and After describe the change, in the way of the history of the
	// finding.
	Before string    `json:"before,omitempty"`
	After  string    `json:"after,omitempty"`
	Actor  string    `json:"actor,omitempty"`
	ScanID int64     `json:"scan_id,omitempty"`
	Time   time.Time `json:"time"`

	Finding     string   `json:"finding_id"`
	URL         string   `json:"url,omitempty"`
	Cluster     string   `json:"cluster"`
	ClusterID   string   `json:"cluster_id"`
	Source      string   `json:"source"`
	Rule        string   `json:"rule"`
	Title       string   `json:"title"`
	Description string   `json:"description,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
	Category    string   `json:"category,omitempty"`
	Severity    string   `json:"severity"`
	Working     string   `json:"working_severity"`
	Risk        int      `json:"risk"`
	State       string   `json:"state"`
	Status      string   `json:"status"`
	Disposition string   `json:"disposition"`
	Assignee    string   `json:"assignee,omitempty"`
	Muted       bool     `json:"muted"`
	Kind        string   `json:"kind"`
	Namespace   string   `json:"namespace,omitempty"`
	Name        string   `json:"name"`
	Object      string   `json:"object"`
	Team        string   `json:"team,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	Exposed     bool     `json:"exposed"`
	Critical    bool     `json:"critical_asset"`

	Image     string  `json:"image,omitempty"`
	Package   string  `json:"package,omitempty"`
	Installed string  `json:"package_version,omitempty"`
	Fixed     string  `json:"fixed_version,omitempty"`
	CVE       string  `json:"cve,omitempty"`
	CVSS      float64 `json:"cvss,omitempty"`
	EPSS      float64 `json:"epss,omitempty"`
	Exploited bool    `json:"known_exploited"`
	CWE       string  `json:"cwe,omitempty"`
	Line      int     `json:"line,omitempty"`

	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Resolved  time.Time `json:"resolved_at,omitzero"`

	// Fields are the settings that prove the finding, and Evidence their values
	// if the connection sends them.
	Fields   []string          `json:"evidence_fields,omitempty"`
	Evidence []domain.Evidence `json:"evidence,omitempty"`

	fix *domain.Vulnerability
}

func eventID(parts ...any) string {
	sum := sha256.Sum256([]byte(fmt.Sprintln(parts...)))
	return hex.EncodeToString(sum[:16])
}

// record describes a finding as it is now.
func (service *Service) record(item store.Finding, evidence bool) Record {
	result := Record{
		Finding: item.ID, URL: service.link(item.ID), Cluster: item.Cluster, ClusterID: item.ClusterID, Source: item.Source, Rule: item.Rule, Title: item.Title, Category: item.Category,
		Severity: item.Severity, Working: item.WorkingSeverity, Risk: item.Risk, State: item.State, Status: item.Status, Disposition: item.Disposition, Assignee: item.Assignee, Muted: item.Muted,
		Kind: item.Kind, Namespace: item.Namespace, Name: item.Name, Object: item.Object, Team: item.Team, Tags: item.Tags, Exposed: item.Exposed, Critical: item.CriticalAsset,
		Image: item.Image, Package: item.Package, CVSS: item.CVSS, EPSS: item.EPSS, Exploited: item.KnownExploited, FirstSeen: item.FirstSeen.UTC(), LastSeen: item.LastSeen.UTC(), Resolved: item.ResolvedAt.UTC(),
	}
	if item.ResolvedAt.IsZero() {
		result.Resolved = time.Time{}
	}
	// The details of an old finding can be missing. The rest is still true.
	switch item.Source {
	case store.SourceVulnerability:
		var details history.VulnerabilityDetails
		if json.Unmarshal(item.Payload, &details) == nil {
			result.fix = &details.Vulnerability
			result.Description, result.Installed, result.Fixed = details.Summary, details.Version, details.FixedVersion
		}
		for _, name := range append([]string{item.Rule}, details.Aliases...) {
			if strings.HasPrefix(name, "CVE-") {
				result.CVE = name
				break
			}
		}
		if result.Fixed != "" {
			result.Remediation = fmt.Sprintf("Update %s from %s to %s or newer.", result.Package, result.Installed, result.Fixed)
		} else {
			result.Remediation = "No fixed version is known yet. Remove the package if the application does not need it, and limit who can reach the workload."
		}
	case store.SourceCode:
		var details domain.CodeFinding
		if json.Unmarshal(item.Payload, &details) == nil {
			result.Description, result.Remediation, result.CWE, result.Line = details.Message, details.Remediation, details.CWE, details.Line
			if evidence && details.Snippet != "" {
				result.Evidence = []domain.Evidence{{Field: "code", Value: details.Snippet}}
			}
		}
	default:
		var details domain.Finding
		if json.Unmarshal(item.Payload, &details) == nil {
			result.Description, result.Remediation = details.Description, details.Remediation
			for _, item := range details.Evidence {
				if item.Field != "" {
					result.Fields = append(result.Fields, item.Field)
				}
			}
			if evidence {
				result.Evidence = details.Evidence
			}
		}
	}
	return result
}

func (service *Service) link(finding string) string {
	if service.Address == "" {
		return ""
	}
	return service.Address + "/findings?" + url.Values{"cluster": {"all"}, "open": {finding}}.Encode()
}

func (service *Service) changed(item store.Changed, evidence bool) Record {
	result := service.record(item.Finding, evidence)
	result.EventID, result.Event, result.Time = eventID("event", item.Finding.ID, item.ID), item.Type, item.At.UTC()
	result.Before, result.After, result.Actor, result.ScanID = item.Before, item.After, item.Actor, item.ScanID
	return result
}

func (service *Service) listed(item store.Finding, scan int64, evidence bool) Record {
	result := service.record(item, evidence)
	result.EventID, result.Event, result.Time, result.ScanID = eventID(eventSnapshot, item.ID, scan), eventSnapshot, item.LastSeen.UTC(), scan
	return result
}

// sample is what "Try the connection" sends.
func (service *Service) sample() Record {
	now := service.Store.Now().UTC()
	return Record{
		EventID: eventID(eventTest, now.UnixNano()), Event: eventTest, Time: now, Finding: eventID(eventTest), Cluster: "kubehunt-test", ClusterID: "kubehunt-test", Source: store.SourcePosture, Rule: "KUBEHUNT-TEST",
		Title: "KubeHunt connection test", Description: "KubeHunt sent this event to try the connection. It is not a finding.", Remediation: "Nothing has to be done.", Severity: string(domain.SeverityInfo), Working: string(domain.SeverityInfo),
		State: store.StateResolved, Status: store.StatusDone, Disposition: store.DispositionUndetermined, Kind: "Deployment", Namespace: "kubehunt", Name: "connection-test", Object: testObject, FirstSeen: now, LastSeen: now, Resolved: now,
	}
}

func product() string { return version.Version }
