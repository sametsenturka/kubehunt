package machine

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/version"
)

// GitHub code scanning rejects or truncates files beyond these limits.
const (
	MaxResults     = 25_000
	maxTextLength  = 1024
	informationURI = "https://github.com/sametsenturka/kubehunt"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool struct {
		Driver sarifDriver `json:"driver"`
	} `json:"tool"`
	Results     []sarifResult     `json:"results"`
	Invocations []sarifInvocation `json:"invocations"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifInvocation struct {
	ExecutionSuccessful bool                `json:"executionSuccessful"`
	Notifications       []sarifNotification `json:"toolExecutionNotifications,omitempty"`
}

type sarifNotification struct {
	Level   string       `json:"level"`
	Message sarifMessage `json:"message"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID               string          `json:"id"`
	Name             string          `json:"name"`
	ShortDescription sarifMessage    `json:"shortDescription"`
	FullDescription  sarifMessage    `json:"fullDescription"`
	Help             sarifMessage    `json:"help"`
	HelpURI          string          `json:"helpUri,omitempty"`
	Properties       sarifProperties `json:"properties"`
}

type sarifProperties struct {
	SecuritySeverity string   `json:"security-severity,omitempty"`
	Precision        string   `json:"precision,omitempty"`
	Tags             []string `json:"tags"`
}

type sarifResult struct {
	RuleID       string            `json:"ruleId"`
	RuleIndex    int               `json:"ruleIndex"`
	Level        string            `json:"level"`
	Message      sarifMessage      `json:"message"`
	Locations    []sarifLocation   `json:"locations"`
	Fingerprints map[string]string `json:"partialFingerprints"`
	rank         float64
}

type sarifLocation struct {
	Physical struct {
		Artifact struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
		Region struct {
			StartLine   int `json:"startLine"`
			StartColumn int `json:"startColumn,omitempty"`
		} `json:"region"`
	} `json:"physicalLocation"`
	Logical []sarifLogical `json:"logicalLocations,omitempty"`
}

type sarifLogical struct {
	FullyQualifiedName string `json:"fullyQualifiedName"`
	Kind               string `json:"kind"`
}

// SARIF writes a SARIF 2.1.0 log. Insights are not results, because a model
// observation is not a finding.
type SARIF struct {
	// Notices are warnings about the log itself, such as a limit.
	Notices []string
}

func (format SARIF) Render(writer io.Writer, result domain.ScanResult) error {
	build := sarifBuilder{index: map[string]int{}}
	for _, notice := range format.Notices {
		build.notify("warning", notice)
	}
	for _, finding := range result.Findings {
		build.finding(finding)
	}
	if result.Images != nil {
		for _, image := range result.Images.Images {
			build.image(image)
		}
		for _, warning := range result.Images.Database.Warnings {
			build.notify("warning", warning)
		}
	}
	if result.Code != nil {
		build.code(result.Code)
	}
	for _, gap := range result.State.Gaps {
		build.notify("warning", fmt.Sprintf("%s were not collected (%s), so some checks did not run.", gap.Kind, gap.Reason))
	}
	if len(build.results) > MaxResults {
		// Keep the most severe results.
		slices.SortStableFunc(build.results, func(left, right sarifResult) int { return cmp.Compare(right.rank, left.rank) })
		build.notify("warning", fmt.Sprintf("%d results are omitted because SARIF consumers accept at most %d. Use JSON for the complete report.", len(build.results)-MaxResults, MaxResults))
		build.results = build.results[:MaxResults]
	}
	run := sarifRun{Results: build.results, Invocations: []sarifInvocation{{ExecutionSuccessful: true, Notifications: build.notifications}}}
	if run.Results == nil {
		run.Results = []sarifResult{}
	}
	if build.rules == nil {
		build.rules = []sarifRule{}
	}
	run.Tool.Driver = sarifDriver{Name: "KubeHunt", Version: version.Version, InformationURI: informationURI, Rules: build.rules}
	encoder := json.NewEncoder(writer)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(sarifLog{Schema: "https://json.schemastore.org/sarif-2.1.0.json", Version: "2.1.0", Runs: []sarifRun{run}}); err != nil {
		return fmt.Errorf("render SARIF report: %w", err)
	}
	return nil
}

type sarifBuilder struct {
	rules         []sarifRule
	index         map[string]int
	results       []sarifResult
	notifications []sarifNotification
}

func (build *sarifBuilder) notify(level, text string) {
	build.notifications = append(build.notifications, sarifNotification{Level: level, Message: sarifMessage{Text: text}})
}

func (build *sarifBuilder) rule(definition sarifRule) int {
	if index, found := build.index[definition.ID]; found {
		// One advisory can have several severities. The rule shows the highest.
		existing := &build.rules[index].Properties
		if number(definition.Properties.SecuritySeverity) > number(existing.SecuritySeverity) {
			existing.SecuritySeverity = definition.Properties.SecuritySeverity
		}
		return index
	}
	definition.Name = strings.ReplaceAll(definition.ID, "-", "")
	definition.ShortDescription.Text = limit(definition.ShortDescription.Text)
	definition.FullDescription.Text = limit(cmp.Or(definition.FullDescription.Text, definition.ShortDescription.Text))
	definition.Help.Text = cmp.Or(definition.Help.Text, "No remediation is published.")
	build.index[definition.ID] = len(build.rules)
	build.rules = append(build.rules, definition)
	return len(build.rules) - 1
}

func number(value string) float64 {
	result, _ := strconv.ParseFloat(value, 64)
	return result
}

func (build *sarifBuilder) add(ruleIndex int, severity string, level, message, uri string, line, column int, logical []sarifLogical, fingerprint string) {
	location := sarifLocation{Logical: logical}
	location.Physical.Artifact.URI = uri
	location.Physical.Region.StartLine, location.Physical.Region.StartColumn = max(1, line), column
	build.results = append(build.results, sarifResult{
		RuleID: build.rules[ruleIndex].ID, RuleIndex: ruleIndex, Level: level, Message: sarifMessage{Text: message},
		Locations: []sarifLocation{location}, Fingerprints: map[string]string{"kubehunt/v1": fingerprint}, rank: number(severity),
	})
}

func (build *sarifBuilder) finding(finding domain.Finding) {
	severity := securitySeverity(finding.Severity, 0)
	index := build.rule(sarifRule{
		ID: finding.RuleID, ShortDescription: sarifMessage{finding.Title}, FullDescription: sarifMessage{finding.Description}, Help: sarifMessage{finding.Remediation},
		HelpURI:    "https://owasp.org/www-project-kubernetes-top-ten/",
		Properties: sarifProperties{SecuritySeverity: severity, Precision: "high", Tags: []string{"security", "kubernetes", "OWASP-" + finding.PrimaryOWASP.ID}},
	})
	resource := finding.Resource
	parts := []string{"kubernetes"}
	name := resource.Kind + "/" + resource.Name
	if resource.Namespace != "" {
		parts = append(parts, resource.Namespace)
		name = resource.Namespace + "/" + name
	}
	parts = append(parts, resource.Kind, resource.Name)
	messages := make([]string, 0, len(finding.Evidence))
	for _, evidence := range finding.Evidence {
		messages = append(messages, evidence.Message)
	}
	build.add(index, severity, level(finding.Severity), strings.TrimSpace(finding.Title+" in "+name+": "+strings.Join(messages, "; ")), location(parts...), 1, 0,
		[]sarifLogical{{FullyQualifiedName: name, Kind: "resource"}}, finding.Fingerprint)
}

func (build *sarifBuilder) image(image domain.ImageReport) {
	if image.Error != "" {
		build.notify("warning", "Image "+image.Reference+" was not assessed: "+image.Error)
		return
	}
	for _, item := range image.Vulnerabilities {
		severity := securitySeverity(item.Severity, item.CVSS)
		tags := []string{"security", "vulnerability", item.Ecosystem}
		if item.KnownExploited {
			tags = append(tags, "known-exploited")
		}
		index := build.rule(sarifRule{
			ID: item.ID, ShortDescription: sarifMessage{cmp.Or(item.Summary, item.ID)}, Help: sarifMessage{"Update the affected package to a fixed version."}, HelpURI: item.URL,
			Properties: sarifProperties{SecuritySeverity: severity, Precision: "high", Tags: tags},
		})
		fixed := "No fixed version is published."
		if item.FixedVersion != "" {
			fixed = "Fixed in " + item.FixedVersion + "."
		}
		sum := sha256.Sum256([]byte(strings.Join([]string{item.ID, image.Reference, item.Package, item.Path}, "\x00")))
		build.add(index, severity, level(item.Severity), fmt.Sprintf("%s affects %s %s in image %s. %s", item.ID, item.Package, item.Version, image.Reference, fixed), location("images", image.Reference), 1, 0,
			[]sarifLogical{{FullyQualifiedName: image.Reference, Kind: "module"}}, hex.EncodeToString(sum[:]))
	}
}

func (build *sarifBuilder) code(scan *domain.CodeScan) {
	prefix := ""
	if !filepath.IsAbs(scan.Root) && !strings.HasPrefix(filepath.ToSlash(filepath.Clean(scan.Root)), "../") && scan.Files > 0 {
		// Code scanning resolves paths from the repository root.
		prefix = filepath.ToSlash(filepath.Clean(scan.Root))
	}
	for _, finding := range scan.Findings {
		severity := securitySeverity(finding.Severity, 0)
		index := build.rule(sarifRule{
			ID: finding.RuleID, ShortDescription: sarifMessage{finding.Title}, FullDescription: sarifMessage{finding.Title}, Help: sarifMessage{finding.Remediation},
			HelpURI:    "https://cwe.mitre.org/data/definitions/" + strings.TrimPrefix(finding.CWE, "CWE-") + ".html",
			Properties: sarifProperties{SecuritySeverity: severity, Precision: finding.Confidence, Tags: []string{"security", "external/cwe/" + strings.ToLower(finding.CWE)}},
		})
		file := finding.Path
		if prefix != "" && path.Base(prefix) != finding.Path {
			file = path.Join(prefix, finding.Path)
		} else if prefix != "" {
			file = prefix
		}
		build.add(index, severity, level(finding.Severity), finding.Title+". "+finding.Message, location(strings.Split(file, "/")...), finding.Line, finding.Column, nil, finding.Fingerprint)
	}
	for _, skipped := range scan.Skipped {
		build.notify("note", skipped.Path+" was skipped: "+skipped.Reason)
	}
}

// location builds a relative URI. Every segment is escaped, because image
// references contain colons that would read as a URI scheme.
func location(parts ...string) string {
	var segments []string
	for _, part := range parts {
		for segment := range strings.SplitSeq(part, "/") {
			segments = append(segments, strings.ReplaceAll(url.PathEscape(segment), ":", "%3A"))
		}
	}
	return strings.Join(segments, "/")
}

func level(severity domain.Severity) string {
	switch severity {
	case domain.SeverityCritical, domain.SeverityHigh:
		return "error"
	case domain.SeverityMedium, domain.SeverityUnknown:
		return "warning"
	default:
		return "note"
	}
}

// securitySeverity returns the score that GitHub maps back to a severity name.
func securitySeverity(severity domain.Severity, cvss float64) string {
	if cvss > 0 {
		return strconv.FormatFloat(cvss, 'f', 1, 64)
	}
	return map[domain.Severity]string{domain.SeverityCritical: "9.5", domain.SeverityHigh: "8.0", domain.SeverityMedium: "5.5", domain.SeverityLow: "2.0", domain.SeverityInfo: "0.1"}[severity]
}

func limit(text string) string {
	if runes := []rune(text); len(runes) > maxTextLength {
		return string(runes[:maxTextLength-1]) + "…"
	}
	return text
}
