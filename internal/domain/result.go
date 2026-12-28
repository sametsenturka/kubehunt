package domain

import "time"

// ScanResult is everything one cluster scan produced. Optional modules are nil
// when they were not requested, which is different from an empty result.
type ScanResult struct {
	State     ClusterState
	Findings  []Finding
	Coverage  []CategoryCoverage
	Network   *NetworkGraph
	Images    *ImageScan
	Code      *CodeScan
	Insights  *InsightReport
	Workloads []WorkloadRisk
	// Monitored holds the rules of the organization that are only being watched.
	// They have no findings, and no score counts them.
	Monitored []MonitoredRule
	// CloudRules holds coverage of DomainCloud rules (which have no primary
	// OWASP mapping) that apply to this cluster's cloud platform.
	CloudRules []RuleCoverage `json:"cloudRules,omitempty"`
}

type CoverageStatus string

const (
	CoverageEvaluated   CoverageStatus = "evaluated"
	CoveragePartial     CoverageStatus = "partial"
	CoverageNotAssessed CoverageStatus = "not_assessed"
)

// CategoryCoverage states how much of one OWASP category this scan assessed.
type CategoryCoverage struct {
	Category    OWASPCategory  `json:"category"`
	Status      CoverageStatus `json:"status"`
	Findings    int            `json:"findings"`
	Rules       []RuleCoverage `json:"rules,omitempty"`
	Limitations []string       `json:"limitations,omitempty"`
}

type RuleCoverage struct {
	RuleID   string         `json:"ruleId"`
	Title    string         `json:"title"`
	Severity Severity       `json:"severity,omitempty"`
	Status   CoverageStatus `json:"status"`
	Reason   string         `json:"reason,omitempty"`
	// CrossNamespace rules can use data from other namespaces, so a scan of one
	// namespace cannot prove that their findings are gone.
	CrossNamespace bool `json:"crossNamespace,omitempty"`
	// Checked is the number of objects that the rule applies to.
	Checked int `json:"checked"`
	// Custom marks a rule of the organization. Its other fields say which version
	// ran, and what it could not check.
	Custom       bool               `json:"custom,omitempty"`
	Version      int                `json:"version,omitempty"`
	MissingKinds []string           `json:"missingKinds,omitempty"`
	Unassessed   []UnassessedObject `json:"unassessed,omitempty"`
	// CloudCategory groups DomainCloud rule coverage for display.
	CloudCategory string `json:"cloudCategory,omitempty"`
}

// UnassessedObject is an object that a rule applies to but could not check.
type UnassessedObject struct {
	Resource ResourceReference `json:"resource"`
	Reason   string            `json:"reason"`
}

// MonitoredRule is what a rule would find if it was on.
type MonitoredRule struct {
	RuleCoverage
	Failed   int               `json:"failed"`
	Examples []MonitoredObject `json:"examples,omitempty"`
}

// MonitoredObject is an object that breaks a rule.
type MonitoredObject struct {
	Resource ResourceReference `json:"resource"`
	Message  string            `json:"message"`
}

// RiskFactor explains one contribution to a contextual risk score.
type RiskFactor struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Points int    `json:"points"`
}

// WorkloadRisk combines posture, exposure, identity, and vulnerability facts
// about one workload.
type WorkloadRisk struct {
	Resource         ResourceReference `json:"resource"`
	Score            int               `json:"score"`
	Factors          []RiskFactor      `json:"factors,omitempty"`
	InternetExposed  bool              `json:"internetExposed"`
	Findings         int               `json:"findings"`
	HighestSeverity  Severity          `json:"highestSeverity"`
	Vulnerabilities  int               `json:"vulnerabilities"`
	ReachableTargets int               `json:"reachableTargets"`
}

// NetworkGraph describes connections that NetworkPolicy configuration permits.
// It never claims that a CNI enforces the policies or that traffic occurred.
type NetworkGraph struct {
	Nodes          []NetworkNode `json:"nodes,omitempty"`
	Edges          []NetworkEdge `json:"edges,omitempty"`
	TotalEdges     int           `json:"totalEdges"`
	Truncated      bool          `json:"truncated"`
	Limitations    []string      `json:"limitations,omitempty"`
	NotAssessed    string        `json:"notAssessed,omitempty"`
	IsolatedCount  int           `json:"isolatedCount"`
	ExposedCount   int           `json:"exposedCount"`
	WorkloadsCount int           `json:"workloadsCount"`
}

type NetworkNode struct {
	ID              string            `json:"id"`
	Resource        ResourceReference `json:"resource"`
	Pods            int               `json:"pods"`
	HostNetwork     bool              `json:"hostNetwork"`
	IngressIsolated bool              `json:"ingressIsolated"`
	EgressIsolated  bool              `json:"egressIsolated"`
	InternetEgress  bool              `json:"internetEgress"`
	Exposures       []NetworkExposure `json:"exposures,omitempty"`
}

// NetworkExposure is a declared entry point from outside the cluster.
type NetworkExposure struct {
	Via     string         `json:"via"`
	Kind    string         `json:"kind"`
	Ports   string         `json:"ports"`
	Status  ExposureStatus `json:"status"`
	Message string         `json:"message,omitempty"`
}

type ExposureStatus string

const (
	// ExposureOpen means policy intent admits public sources.
	ExposureOpen ExposureStatus = "open"
	// ExposureRestricted means only listed public ranges are admitted.
	ExposureRestricted ExposureStatus = "restricted"
	// ExposureBlocked means an entry point exists but policy admits no public source.
	ExposureBlocked ExposureStatus = "blocked"
	// ExposureInternal means the entry point is annotated as internal.
	ExposureInternal ExposureStatus = "internal"
	// ExposureProxied means an Ingress routes here through a controller whose
	// own reachability is unknown.
	ExposureProxied ExposureStatus = "proxied"
)

// Public reports whether the entry point can admit public sources.
func (exposure NetworkExposure) Public() bool {
	return exposure.Status == ExposureOpen || exposure.Status == ExposureRestricted || exposure.Status == ExposureProxied
}

// PubliclyExposed reports whether any declared entry point can admit public sources.
func (node NetworkNode) PubliclyExposed() bool {
	for _, exposure := range node.Exposures {
		if exposure.Public() {
			return true
		}
	}
	return false
}

type NetworkEdge struct {
	From   string `json:"from"`
	To     string `json:"to"`
	Ports  string `json:"ports"`
	Reason string `json:"reason,omitempty"`
}

type ImageScan struct {
	Images      []ImageReport         `json:"images,omitempty"`
	Database    VulnerabilityDatabase `json:"database"`
	Limitations []string              `json:"limitations,omitempty"`
}

type VulnerabilityDatabase struct {
	Source    string    `json:"source"`
	UpdatedAt time.Time `json:"updatedAt"`
	Stale     bool      `json:"stale"`
	KEV       bool      `json:"kev"`
	EPSS      bool      `json:"epss"`
	// KEVDate and EPSSDate are the days on which the sources published the data.
	KEVDate    string   `json:"kevDate,omitempty"`
	EPSSDate   string   `json:"epssDate,omitempty"`
	Warnings   []string `json:"warnings,omitempty"`
	Ecosystems []string `json:"ecosystems,omitempty"`
}

type ImageReport struct {
	Reference       string              `json:"reference"`
	Digest          string              `json:"digest,omitempty"`
	OS              string              `json:"os,omitempty"`
	Packages        int                 `json:"packages"`
	Workloads       []ResourceReference `json:"workloads,omitempty"`
	Vulnerabilities []Vulnerability     `json:"vulnerabilities,omitempty"`
	Hidden          int                 `json:"hidden"`
	NotAssessed     []string            `json:"notAssessed,omitempty"`
	Error           string              `json:"error,omitempty"`
	// Inventory is too large for a report. The history keeps it by itself.
	Inventory *ImageInventory `json:"-"`
}

type Vulnerability struct {
	ID             string   `json:"id"`
	Aliases        []string `json:"aliases,omitempty"`
	Summary        string   `json:"summary,omitempty"`
	Severity       Severity `json:"severity"`
	CVSS           float64  `json:"cvss"`
	CVSSVector     string   `json:"cvssVector,omitempty"`
	Package        string   `json:"package"`
	Version        string   `json:"version"`
	Ecosystem      string   `json:"ecosystem"`
	Path           string   `json:"path,omitempty"`
	FixedVersion   string   `json:"fixedVersion,omitempty"`
	KnownExploited bool     `json:"knownExploited"`
	EPSS           float64  `json:"epss"`
	Priority       int      `json:"priority"`
	URL            string   `json:"url"`
}

type CodeScan struct {
	Root       string         `json:"root"`
	Files      int            `json:"files"`
	Languages  map[string]int `json:"languages,omitempty"`
	Findings   []CodeFinding  `json:"findings,omitempty"`
	Suppressed int            `json:"suppressed"`
	Skipped    []SkippedFile  `json:"skipped,omitempty"`
}

type SkippedFile struct {
	Path   string `json:"path,omitempty"`
	Reason string `json:"reason,omitempty"`
}

type CodeFinding struct {
	Fingerprint string         `json:"fingerprint"`
	RuleID      string         `json:"ruleId"`
	Title       string         `json:"title"`
	Severity    Severity       `json:"severity"`
	Confidence  string         `json:"confidence"`
	CWE         string         `json:"cwe"`
	Language    string         `json:"language"`
	Path        string         `json:"path"`
	Line        int            `json:"line"`
	Column      int            `json:"column"`
	Snippet     string         `json:"snippet,omitempty"`
	Message     string         `json:"message,omitempty"`
	Remediation string         `json:"remediation"`
	Trace       []CodeLocation `json:"trace,omitempty"`
}

type CodeLocation struct {
	Line    int    `json:"line"`
	Message string `json:"message"`
}

// InsightReport contains unsupervised model output. Insights are observations
// about unusual configuration and never alter findings, severities, or exit status.
type InsightReport struct {
	Model       string              `json:"model"`
	Populations []InsightPopulation `json:"populations,omitempty"`
	Insights    []Insight           `json:"insights,omitempty"`
}

type InsightPopulation struct {
	Name        string   `json:"name"`
	Samples     int      `json:"samples"`
	Trained     bool     `json:"trained"`
	Reason      string   `json:"reason,omitempty"`
	Threshold   float64  `json:"threshold"`
	FeatureList []string `json:"featureList,omitempty"`
}

type Insight struct {
	Population string            `json:"population"`
	Resource   ResourceReference `json:"resource"`
	Score      float64           `json:"score"`
	Drivers    []InsightDriver   `json:"drivers,omitempty"`
}

type InsightDriver struct {
	Feature   string  `json:"feature"`
	Value     float64 `json:"value"`
	Typical   float64 `json:"typical"`
	Deviation float64 `json:"deviation"`
}
