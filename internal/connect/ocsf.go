package connect

import (
	"strconv"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// OCSFVersion is the version of the Open Cybersecurity Schema Framework that the
// events follow.
const OCSFVersion = "1.10.0"

const (
	classVulnerability = 2002
	classCompliance    = 2003
)

type object = map[string]any

var (
	classNames    = map[int]string{classVulnerability: "Vulnerability Finding", classCompliance: "Compliance Finding"}
	activityNames = map[int]string{1: "Create", 2: "Update", 3: "Close"}
	severityIDs   = map[string]int{string(domain.SeverityInfo): 1, string(domain.SeverityLow): 2, string(domain.SeverityMedium): 3, string(domain.SeverityHigh): 4, string(domain.SeverityCritical): 5}
	severityNames = []string{"Unknown", "Informational", "Low", "Medium", "High", "Critical"}
	statusNames   = []string{"Unknown", "New", "In Progress", "Suppressed", "Resolved"}
)

func activity(record Record) int {
	switch record.Event {
	case store.EventOpened:
		return 1
	case store.EventResolved, store.EventRetired:
		return 3
	}
	return 2
}

// progress translates the state and the triage of a finding.
func progress(record Record) int {
	switch {
	case record.State == store.StateResolved:
		return 4
	case record.Muted:
		return 3
	case record.Status != store.StatusNew:
		return 2
	}
	return 1
}

// put adds a value unless it is empty.
func put(target object, name, value string) {
	if value != "" {
		target[name] = value
	}
}

// ocsf returns the event for a record.
func ocsf(record Record) object {
	class := classCompliance
	if record.Source == store.SourceVulnerability || record.Source == store.SourceCode {
		class = classVulnerability
	}
	done, severity, status := activity(record), severityIDs[record.Working], progress(record)
	info := object{"uid": record.Finding, "title": record.Title, "first_seen_time": millis(record.FirstSeen), "last_seen_time": millis(record.LastSeen), "created_time": millis(record.FirstSeen), "modified_time": millis(record.Time),
		"analytic": object{"type_id": 1, "type": "Rule", "uid": record.Rule, "name": record.Title}}
	put(info, "desc", record.Description)
	put(info, "src_url", record.URL)
	if !record.Resolved.IsZero() {
		info["resolved_time"] = millis(record.Resolved)
	}
	resource := object{"uid": record.ClusterID + "/" + record.Object, "name": record.Name, "type": record.Kind, "role_id": 3, "role": "Affected", "labels": []string{"cluster:" + record.Cluster}}
	put(resource, "namespace", record.Namespace)
	if record.Critical {
		resource["criticality"] = "Critical"
	}
	if record.Team != "" {
		resource["group"] = object{"name": record.Team}
	}
	event := object{
		"activity_id": done, "activity_name": activityNames[done], "category_uid": 2, "category_name": "Findings", "class_uid": class, "class_name": classNames[class], "type_uid": class*100 + done, "type_name": classNames[class] + ": " + activityNames[done],
		"time": millis(record.Time), "severity_id": severity, "severity": severityNames[severity], "status_id": status, "status": statusNames[status], "message": record.Title, "risk_score": record.Risk,
		"metadata":     object{"version": OCSFVersion, "uid": record.EventID, "product": object{"name": "KubeHunt", "vendor_name": "KubeHunt", "version": product()}},
		"finding_info": info, "resources": []object{resource},
		// What OCSF has no place for.
		"unmapped": object{"kubehunt": object{"event": record.Event, "before": record.Before, "after": record.After, "actor": record.Actor, "scan_id": record.ScanID, "rule_severity": record.Severity, "state": record.State, "status": record.Status, "disposition": record.Disposition, "assignee": record.Assignee, "exposed": record.Exposed, "tags": record.Tags, "source": record.Source}},
	}
	if class == classVulnerability {
		event["vulnerabilities"] = []object{vulnerability(record)}
		return event
	}
	state, id := "Fail", 3
	if record.State == store.StateResolved {
		state, id = "Pass", 1
	}
	compliance := object{"status_id": id, "status": state, "checks": []object{{"uid": record.Rule, "name": record.Title, "status_id": id, "status": state, "severity_id": severity}}}
	if record.Category != "" {
		compliance["standards"], compliance["control"] = []string{"OWASP Kubernetes Top 10"}, record.Category
	}
	event["compliance"] = compliance
	if record.Remediation != "" {
		event["remediation"] = object{"desc": record.Remediation}
	}
	if len(record.Evidence) > 0 {
		var evidences []object
		for _, item := range record.Evidence {
			evidences = append(evidences, object{"data": object{"field": item.Field, "value": item.Value, "message": item.Message}})
		}
		event["evidences"] = evidences
	}
	return event
}

func vulnerability(record Record) object {
	result := object{"title": record.Title, "severity": severityNames[severityIDs[record.Severity]], "is_exploit_available": record.Exploited, "is_fix_available": record.Fixed != "", "first_seen_time": millis(record.FirstSeen), "last_seen_time": millis(record.LastSeen)}
	put(result, "desc", record.Description)
	if record.Remediation != "" {
		result["remediation"] = object{"desc": record.Remediation}
	}
	if record.Source == store.SourceCode {
		result["cwe"] = object{"uid": strings.TrimPrefix(record.CWE, "CWE-")}
		if record.CWE == "" {
			delete(result, "cwe")
			result["advisory"] = object{"uid": record.Rule}
		}
		code := object{"file": object{"name": record.Name[strings.LastIndex(record.Name, "/")+1:], "path": record.Name, "type_id": 1}}
		if record.Line > 0 {
			code["start_line"], code["end_line"] = record.Line, record.Line
		}
		result["affected_code"] = []object{code}
		return result
	}
	if record.CVE != "" {
		cve := object{"uid": record.CVE}
		if record.fix != nil && record.fix.CVSSVector != "" {
			cve["cvss"] = []object{{"base_score": record.CVSS, "version": vectorVersion(record.fix.CVSSVector), "vector_string": record.fix.CVSSVector}}
		}
		if record.EPSS > 0 {
			cve["epss"] = object{"score": strconv.FormatFloat(record.EPSS, 'f', -1, 64)}
		}
		result["cve"] = cve
	} else {
		result["advisory"] = object{"uid": record.Rule}
	}
	if record.Package != "" {
		affected := object{"name": record.Package, "version": record.Installed}
		put(affected, "fixed_in_version", record.Fixed)
		result["affected_packages"] = []object{affected}
	}
	if record.fix != nil && record.fix.URL != "" {
		result["references"] = []string{record.fix.URL}
	}
	return result
}

// vectorVersion reads the version from the start of a CVSS vector. Only version
// 2 has none.
func vectorVersion(vector string) string {
	if rest, found := strings.CutPrefix(vector, "CVSS:"); found {
		version, _, _ := strings.Cut(rest, "/")
		return version
	}
	return "2.0"
}

func millis(at time.Time) int64 { return at.UnixMilli() }
