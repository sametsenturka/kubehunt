package app

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/sametsenturka/kubehunt/internal/cloud"
	"github.com/sametsenturka/kubehunt/internal/custom"
	"github.com/sametsenturka/kubehunt/internal/domain"
	graphbuild "github.com/sametsenturka/kubehunt/internal/graph/build"
	"github.com/sametsenturka/kubehunt/internal/graph/correlate"
	"github.com/sametsenturka/kubehunt/internal/graph/model"
	"github.com/sametsenturka/kubehunt/internal/image"
	"github.com/sametsenturka/kubehunt/internal/insights"
	kubeclient "github.com/sametsenturka/kubehunt/internal/kube/client"
	"github.com/sametsenturka/kubehunt/internal/kube/collectors"
	"github.com/sametsenturka/kubehunt/internal/reach"
	"github.com/sametsenturka/kubehunt/internal/risk"
	"github.com/sametsenturka/kubehunt/internal/rules/catalog"
	"github.com/sametsenturka/kubehunt/internal/rules/engine"
	"github.com/sametsenturka/kubehunt/internal/sast"
	"github.com/sametsenturka/kubehunt/internal/supply"
	"github.com/sametsenturka/kubehunt/internal/vulndb"
)

type ScanOptions struct {
	Kubeconfig          string
	Context             string
	Namespaces          []string
	AllowExecCredential bool
	// AllowPartial reports resource kinds that cannot be read as coverage gaps.
	AllowPartial bool
	Images       ImageOptions
	// CodePath adds a source code scan when it is set.
	CodePath string
	// Rules are the active rules of the organization.
	Rules []custom.Version
	// Cloud configures an agentless cloud-managed cluster scan (e.g. EKS). When
	// non-nil, credentials are minted in-process and kubeconfig is never read.
	Cloud *CloudScanSpec
}

// CloudScanSpec is the in-memory specification for a cloud cluster scan.
type CloudScanSpec = kubeclient.CloudAccess

// CloudCollector gathers normalized cloud control-plane facts for one scan.
type CloudCollector interface {
	Collect(ctx context.Context, spec CloudScanSpec) (domain.CloudState, error)
}

// CloudPreparer resolves the authoritative API server endpoint and cluster CA
// from the cloud control plane before Kubernetes Connect runs.
type CloudPreparer interface {
	PrepareCloud(ctx context.Context, spec CloudScanSpec) (endpoint string, caCertData []byte, err error)
}

// CloudCoverageReporter reports DomainCloud rule coverage separately from OWASP.
type CloudCoverageReporter interface {
	CloudRules(domain.ClusterState) []domain.RuleCoverage
}

type cloudClientProvider struct {
	inner  kubeclient.Provider
	tokens kubeclient.CloudTokenMinter
}

func (provider cloudClientProvider) Connect(ctx context.Context, options kubeclient.Options) (kubeclient.Connection, error) {
	if options.Cloud != nil {
		return kubeclient.DefaultProvider{CloudTokens: provider.tokens}.Connect(ctx, options)
	}
	return provider.inner.Connect(ctx, options)
}

// ImageOptions controls the optional vulnerability scan.
type ImageOptions struct {
	Enabled       bool
	DatabaseDir   string
	Offline       bool
	IgnoreUnfixed bool
}

type ClusterScanner interface {
	Scan(context.Context, ScanOptions) (domain.ScanResult, error)
}

type RuleEngine interface {
	Evaluate(context.Context, domain.ClusterState) ([]domain.Finding, error)
}

// CoverageReporter is implemented by rule engines that can state what they
// assessed.
type CoverageReporter interface {
	Coverage(domain.ClusterState) []domain.CategoryCoverage
}

// ImageScanner scans images for known vulnerabilities.
type ImageScanner func(context.Context, ImageOptions, []supply.Request) (*domain.ImageScan, error)

// CodeScanner scans a source tree.
type CodeScanner func(context.Context, string) (*domain.CodeScan, error)

type GraphBuilder interface {
	Build(domain.ClusterState, []domain.Finding) (*model.Graph, error)
}

type AttackPathCorrelator interface {
	Evaluate(context.Context, *model.Graph) ([]domain.Finding, error)
}

type Scanner struct {
	Clients             kubeclient.Provider
	Collector           collectors.Collector
	Rules               RuleEngine
	GraphBuilder        GraphBuilder
	Correlator          AttackPathCorrelator
	Images              ImageScanner
	Code                CodeScanner
	Now                 func() time.Time
	InitializationError error
	CloudCollectors     map[string]CloudCollector
	CloudTokens         kubeclient.CloudTokenMinter
	// CloudTimeout bounds cloud API collection per scan (default 90s).
	CloudTimeout time.Duration
}

func NewScanner() *Scanner {
	ruleEngine, err := engine.New(catalog.Rules()...)
	return &Scanner{
		Clients:             kubeclient.DefaultProvider{},
		Collector:           collectors.NewClusterCollector(),
		Rules:               ruleEngine,
		GraphBuilder:        graphbuild.Builder{},
		Correlator:          correlate.New(),
		Images:              ScanImages,
		Code:                sast.Scan,
		Now:                 time.Now,
		InitializationError: err,
	}
}

func (scanner *Scanner) Scan(ctx context.Context, options ScanOptions) (domain.ScanResult, error) {
	if scanner.InitializationError != nil {
		return domain.ScanResult{}, fmt.Errorf("scan cluster: initialize rules: %w", scanner.InitializationError)
	}
	if scanner.Clients == nil {
		return domain.ScanResult{}, fmt.Errorf("scan cluster: Kubernetes client provider is nil")
	}
	if scanner.Collector == nil {
		return domain.ScanResult{}, fmt.Errorf("scan cluster: collector is nil")
	}
	if scanner.Rules == nil {
		return domain.ScanResult{}, fmt.Errorf("scan cluster: rule engine is nil")
	}
	if scanner.GraphBuilder == nil {
		return domain.ScanResult{}, fmt.Errorf("scan cluster: graph builder is nil")
	}
	if scanner.Correlator == nil {
		return domain.ScanResult{}, fmt.Errorf("scan cluster: attack path correlator is nil")
	}
	now := scanner.Now
	if now == nil {
		now = time.Now
	}

	clients := scanner.Clients
	var cloudSpec CloudScanSpec
	if options.Cloud != nil {
		cloudSpec = *options.Cloud
		if err := resolveCloudRefs(&cloudSpec); err != nil {
			return domain.ScanResult{}, fmt.Errorf("scan cluster: resolve cloud secret reference: %w", err)
		}
		// Resolve the authoritative endpoint and CA from the cloud API so a
		// user-supplied URL can never steer a cloud token to another host.
		if preparer, ok := scanner.CloudCollectors[cloudSpec.Provider].(CloudPreparer); ok {
			timeout := scanner.CloudTimeout
			if timeout <= 0 {
				timeout = 90 * time.Second
			}
			prepCtx, cancel := context.WithTimeout(ctx, timeout)
			endpoint, caData, prepErr := preparer.PrepareCloud(prepCtx, cloudSpec)
			cancel()
			if prepErr != nil {
				return domain.ScanResult{}, fmt.Errorf("scan cluster: cloud endpoint lookup failed: %s", sanitizeCloudError(prepErr))
			}
			cloudSpec.Endpoint = endpoint
			cloudSpec.CACertData = caData
		} else if cloudSpec.Endpoint == "" {
			return domain.ScanResult{}, fmt.Errorf("scan cluster: cloud context has no authoritative endpoint")
		}
		// Seed IRSA-referenced IAM role ARNs from the K8s collector later in state;
		// also allow pre-supplied role ARNs from config.
		options.Cloud = &cloudSpec
		clients = cloudClientProvider{inner: scanner.Clients, tokens: scanner.CloudTokens}
	}
	connection, err := clients.Connect(ctx, kubeclient.Options{
		Kubeconfig:          options.Kubeconfig,
		Context:             options.Context,
		AllowExecCredential: options.AllowExecCredential,
		Cloud:               options.Cloud,
	})
	if err != nil {
		return domain.ScanResult{}, fmt.Errorf("scan cluster: %w", err)
	}

	metadata := domain.ClusterMetadata{
		Context:   connection.ContextName,
		Name:      connection.ClusterName,
		Server:    connection.Server,
		StartedAt: now().UTC(),
	}
	state, err := scanner.Collector.Collect(ctx, connection.Client, metadata, collectors.Scope{Namespaces: options.Namespaces, AllowPartial: options.AllowPartial})
	state.Cluster.EndedAt = now().UTC()
	if err != nil {
		return domain.ScanResult{State: state}, fmt.Errorf("scan cluster %q: %w", displayClusterName(metadata), err)
	}
	if options.Cloud != nil {
		spec := *options.Cloud
		spec.ReferencedRoleARNs = mergeStrings(spec.ReferencedRoleARNs, irsaRoleARNs(state.ServiceAccounts)...)
		cloudState := scanner.collectCloud(ctx, spec)
		state.Cloud = cloudState
		mergeCloudGaps(&state)
	}
	findings, err := scanner.Rules.Evaluate(ctx, state)
	if err != nil {
		return domain.ScanResult{State: state, Findings: findings}, fmt.Errorf("scan cluster %q: analyze security posture: %w", displayClusterName(metadata), err)
	}
	graph, err := scanner.GraphBuilder.Build(state, findings)
	if err != nil {
		return domain.ScanResult{State: state, Findings: findings}, fmt.Errorf("scan cluster %q: build attack graph: %w", displayClusterName(metadata), err)
	}
	correlated, err := scanner.Correlator.Evaluate(ctx, graph)
	if err != nil {
		return domain.ScanResult{State: state, Findings: findings}, fmt.Errorf("scan cluster %q: correlate attack paths: %w", displayClusterName(metadata), err)
	}
	findings = append(findings, correlated...)
	added, organization, monitored := custom.Apply(ctx, options.Rules, state)
	findings = append(findings, added...)
	sort.SliceStable(findings, func(left, right int) bool {
		if findings[left].Severity.Rank() != findings[right].Severity.Rank() {
			return findings[left].Severity.Rank() > findings[right].Severity.Rank()
		}
		leftKey := findings[left].RuleID + "\x00" + findings[left].Resource.Kind + "\x00" + findings[left].Resource.Namespace + "\x00" + findings[left].Resource.Name + "\x00" + findings[left].Fingerprint
		rightKey := findings[right].RuleID + "\x00" + findings[right].Resource.Kind + "\x00" + findings[right].Resource.Namespace + "\x00" + findings[right].Resource.Name + "\x00" + findings[right].Fingerprint
		return leftKey < rightKey
	})
	result := domain.ScanResult{State: state, Findings: findings, Monitored: monitored}
	if reporter, ok := scanner.Rules.(CoverageReporter); ok {
		result.Coverage = reporter.Coverage(state)
	}
	if reporter, ok := scanner.Rules.(CloudCoverageReporter); ok {
		result.CloudRules = reporter.CloudRules(state)
	}
	if organization != nil {
		result.Coverage = append(result.Coverage, *organization)
	}
	result.Coverage = countCoverage(result.Coverage, findings)
	if result.Network, err = reach.Build(ctx, state); err != nil {
		return result, fmt.Errorf("scan cluster %q: %w", displayClusterName(metadata), err)
	}
	if options.Images.Enabled {
		if scanner.Images == nil {
			return result, fmt.Errorf("scan cluster %q: image scanner is nil", displayClusterName(metadata))
		}
		if result.Images, err = scanner.Images(ctx, options.Images, supply.Requests(state)); err != nil {
			return result, fmt.Errorf("scan cluster %q: %w", displayClusterName(metadata), err)
		}
	}
	if options.CodePath != "" {
		if scanner.Code == nil {
			return result, fmt.Errorf("scan cluster %q: code scanner is nil", displayClusterName(metadata))
		}
		if result.Code, err = scanner.Code(ctx, options.CodePath); err != nil {
			return result, fmt.Errorf("scan cluster %q: %w", displayClusterName(metadata), err)
		}
	}
	risk.Apply(&result)
	result.Insights = insights.Analyze(state, result.Network)
	result.State.Cluster.EndedAt = now().UTC()
	return result, nil
}

func countCoverage(coverage []domain.CategoryCoverage, findings []domain.Finding) []domain.CategoryCoverage {
	for index := range coverage {
		for _, finding := range findings {
			if finding.PrimaryOWASP.ID == coverage[index].Category.ID {
				coverage[index].Findings++
			}
		}
	}
	return coverage
}

// ScanImages pulls images from their registries and matches them against the
// local vulnerability database.
func ScanImages(ctx context.Context, options ImageOptions, requests []supply.Request) (*domain.ImageScan, error) {
	return ScanImageSource(ctx, options, image.Registry{}, requests, nil)
}

// ScanImageSource is ScanImages for another image source.
func ScanImageSource(ctx context.Context, options ImageOptions, source image.Source, requests []supply.Request, progress func(string)) (*domain.ImageScan, error) {
	database, err := vulndb.New(options.DatabaseDir)
	if err != nil {
		return nil, err
	}
	database.Offline, database.Progress = options.Offline, progress
	return supply.Scanner{Source: source, Database: database, IgnoreUnfixed: options.IgnoreUnfixed}.Scan(ctx, requests)
}

// RefreshVulnerabilities downloads the vulnerability data that earlier scans
// used. Without earlier data it does nothing, because the first scan knows best
// what it needs.
func RefreshVulnerabilities(ctx context.Context, options ImageOptions) error {
	database, err := vulndb.New(options.DatabaseDir)
	if err != nil {
		return err
	}
	ecosystems := database.Downloaded()
	if len(ecosystems) == 0 {
		return nil
	}
	return database.Update(ctx, ecosystems)
}

// ContextName is the name that history uses for a cluster without a name of its
// own. A default context is resolved now, so that another default later does
// not mix two clusters.
func ContextName(options ScanOptions) string {
	if options.Context != "" {
		return options.Context
	}
	if name := kubeclient.CurrentContext(options.Kubeconfig); name != "" {
		return name
	}
	return "current context"
}

func displayClusterName(metadata domain.ClusterMetadata) string {
	if metadata.Name != "" {
		return metadata.Name
	}
	return metadata.Context
}

// ImageContents lists the packages of images without looking for
// vulnerabilities.
func ImageContents(ctx context.Context, source image.Source, requests []supply.Request) ([]domain.ImageReport, error) {
	return supply.Scanner{Source: source}.Contents(ctx, requests)
}

func (scanner *Scanner) collectCloud(ctx context.Context, spec CloudScanSpec) *domain.CloudState {
	timeout := scanner.CloudTimeout
	if timeout <= 0 {
		timeout = 90 * time.Second
	}
	cloudCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	collector, ok := scanner.CloudCollectors[spec.Provider]
	if !ok || collector == nil {
		return &domain.CloudState{
			Provider: spec.Provider, Region: spec.Region,
			Gaps: []domain.CloudCollectionGap{{Kind: domain.KindEKSClusterSpec, Provider: spec.Provider, Reason: "no cloud collector is configured for provider " + spec.Provider, Impact: "blocking"}},
		}
	}
	collected, err := collector.Collect(cloudCtx, spec)
	collected.Provider = spec.Provider
	if collected.Region == "" {
		collected.Region = spec.Region
	}
	if err != nil {
		collected.Gaps = append(collected.Gaps, domain.CloudCollectionGap{
			Kind: domain.KindEKSClusterSpec, Provider: spec.Provider,
			Reason: "cloud collection failed: " + sanitizeCloudError(err), Impact: "blocking",
		})
	}
	if collected.EKS == nil {
		hasClusterGap := false
		for _, gap := range collected.Gaps {
			if gap.Kind == domain.KindEKSClusterSpec {
				hasClusterGap = true
			}
		}
		if !hasClusterGap {
			collected.Gaps = append(collected.Gaps, domain.CloudCollectionGap{
				Kind: domain.KindEKSClusterSpec, Provider: spec.Provider,
				Reason: "EKS cluster description was not collected", Impact: "blocking",
			})
		}
	}
	return &collected
}

func mergeCloudGaps(state *domain.ClusterState) {
	if state.Cloud == nil || len(state.Cloud.Gaps) == 0 {
		return
	}
	seen := make(map[string]bool, len(state.Gaps))
	for _, gap := range state.Gaps {
		seen[string(gap.Kind)+"\x00"+gap.Reason] = true
	}
	for _, cloudGap := range state.Cloud.Gaps {
		key := string(cloudGap.Kind) + "\x00" + cloudGap.Reason
		if !seen[key] {
			seen[key] = true
			state.Gaps = append(state.Gaps, domain.CollectionGap{Kind: cloudGap.Kind, Reason: cloudGap.Reason})
		}
	}
}

func irsaRoleARNs(accounts []domain.ServiceAccount) []string {
	var roles []string
	for _, sa := range accounts {
		if arn := sa.Metadata.Annotations["eks.amazonaws.com/role-arn"]; arn != "" {
			roles = append(roles, arn)
		}
	}
	return roles
}

func mergeStrings(base []string, extra ...string) []string {
	seen := make(map[string]bool, len(base)+len(extra))
	out := make([]string, 0, len(base)+len(extra))
	for _, item := range append(append([]string(nil), base...), extra...) {
		if item != "" && !seen[item] {
			seen[item] = true
			out = append(out, item)
		}
	}
	sort.Strings(out)
	return out
}

func sanitizeCloudError(err error) string { return cloud.SanitizeError(err) }

func resolveCloudRefs(spec *CloudScanSpec) error {
	var err error
	resolve := func(ref string, dst *string) error {
		if ref == "" || *dst != "" {
			return nil
		}
		val, err := cloud.ResolveSecretRef(ref, spec.SecretsDir)
		if err != nil {
			return err
		}
		*dst = val
		return nil
	}
	if err = resolve(spec.ExternalIDRef, &spec.ExternalID); err != nil {
		return err
	}
	if err = resolve(spec.SecretAccessKeyRef, &spec.SecretAccessKey); err != nil {
		return err
	}
	return resolve(spec.SessionTokenRef, &spec.SessionToken)
}
