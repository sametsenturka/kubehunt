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
}

type CoverageStatus string

const (
	CoverageEvaluated   CoverageStatus = "evaluated"
	CoveragePartial     CoverageStatus = "partial"
	CoverageNotAssessed CoverageStatus = "not_assessed"
)

// CategoryCoverage states how much of one OWASP category this scan assessed.
type CategoryCoverage struct {
	Category    OWASPCategory
	Status      CoverageStatus
	Findings    int
	Rules       []RuleCoverage
	Limitations []string
}

type RuleCoverage struct {
	RuleID string
	Title  string
	Status CoverageStatus
	Reason string
}

// RiskFactor explains one contribution to a contextual risk score.
type RiskFactor struct {
	ID     string
	Label  string
	Points int
}

// WorkloadRisk combines posture, exposure, identity, and vulnerability facts
// about one workload.
type WorkloadRisk struct {
	Resource         ResourceReference
	Score            int
	Factors          []RiskFactor
	InternetExposed  bool
	Findings         int
	HighestSeverity  Severity
	Vulnerabilities  int
	ReachableTargets int
}

// NetworkGraph describes connections that NetworkPolicy configuration permits.
// It never claims that a CNI enforces the policies or that traffic occurred.
type NetworkGraph struct {
	Nodes          []NetworkNode
	Edges          []NetworkEdge
	TotalEdges     int
	Truncated      bool
	Limitations    []string
	NotAssessed    string
	IsolatedCount  int
	ExposedCount   int
	WorkloadsCount int
}

type NetworkNode struct {
	ID              string
	Resource        ResourceReference
	Pods            int
	HostNetwork     bool
	IngressIsolated bool
	EgressIsolated  bool
	InternetEgress  bool
	Exposures       []NetworkExposure
}

// NetworkExposure is a declared entry point from outside the cluster.
type NetworkExposure struct {
	Via     string
	Kind    string
	Ports   string
	Status  ExposureStatus
	Message string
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
	From   string
	To     string
	Ports  string
	Reason string
}

type ImageScan struct {
	Images      []ImageReport
	Database    VulnerabilityDatabase
	Limitations []string
}

type VulnerabilityDatabase struct {
	Source     string
	UpdatedAt  time.Time
	Stale      bool
	KEV        bool
	EPSS       bool
	Warnings   []string
	Ecosystems []string
}

type ImageReport struct {
	Reference       string
	Digest          string
	OS              string
	Packages        int
	Workloads       []ResourceReference
	Vulnerabilities []Vulnerability
	Hidden          int
	NotAssessed     []string
	Error           string
}

type Vulnerability struct {
	ID             string
	Aliases        []string
	Summary        string
	Severity       Severity
	CVSS           float64
	CVSSVector     string
	Package        string
	Version        string
	Ecosystem      string
	Path           string
	FixedVersion   string
	KnownExploited bool
	EPSS           float64
	Priority       int
	URL            string
}

type CodeScan struct {
	Root       string
	Files      int
	Languages  map[string]int
	Findings   []CodeFinding
	Suppressed int
	Skipped    []SkippedFile
}

type SkippedFile struct {
	Path   string
	Reason string
}

type CodeFinding struct {
	Fingerprint string
	RuleID      string
	Title       string
	Severity    Severity
	Confidence  string
	CWE         string
	Language    string
	Path        string
	Line        int
	Column      int
	Snippet     string
	Message     string
	Remediation string
	Trace       []CodeLocation
}

type CodeLocation struct {
	Line    int
	Message string
}

// InsightReport contains unsupervised model output. Insights are observations
// about unusual configuration and never alter findings, severities, or exit status.
type InsightReport struct {
	Model       string
	Populations []InsightPopulation
	Insights    []Insight
}

type InsightPopulation struct {
	Name        string
	Samples     int
	Trained     bool
	Reason      string
	Threshold   float64
	FeatureList []string
}

type Insight struct {
	Population string
	Resource   ResourceReference
	Score      float64
	Drivers    []InsightDriver
}

type InsightDriver struct {
	Feature   string
	Value     float64
	Typical   float64
	Deviation float64
}
