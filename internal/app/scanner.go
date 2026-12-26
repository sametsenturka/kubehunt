package app

import (
	"context"
	"fmt"
	"sort"
	"time"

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
	"github.com/sametsenturka/kubehunt/internal/rules/builtin/k01"
	"github.com/sametsenturka/kubehunt/internal/rules/builtin/k02"
	"github.com/sametsenturka/kubehunt/internal/rules/builtin/k03"
	"github.com/sametsenturka/kubehunt/internal/rules/builtin/k04"
	"github.com/sametsenturka/kubehunt/internal/rules/builtin/k05"
	"github.com/sametsenturka/kubehunt/internal/rules/builtin/k06"
	"github.com/sametsenturka/kubehunt/internal/rules/builtin/k07"
	"github.com/sametsenturka/kubehunt/internal/rules/builtin/k08"
	"github.com/sametsenturka/kubehunt/internal/rules/builtin/k09"
	"github.com/sametsenturka/kubehunt/internal/rules/builtin/k10"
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
}

func NewScanner() *Scanner {
	registeredRules := append(k01.Rules(), k02.Rules()...)
	registeredRules = append(registeredRules, k03.Rules()...)
	registeredRules = append(registeredRules, k04.Rules()...)
	registeredRules = append(registeredRules, k05.Rules()...)
	registeredRules = append(registeredRules, k06.Rules()...)
	registeredRules = append(registeredRules, k07.Rules()...)
	registeredRules = append(registeredRules, k08.Rules()...)
	registeredRules = append(registeredRules, k09.Rules()...)
	registeredRules = append(registeredRules, k10.Rules()...)
	ruleEngine, err := engine.New(registeredRules...)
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

	connection, err := scanner.Clients.Connect(ctx, kubeclient.Options{
		Kubeconfig:          options.Kubeconfig,
		Context:             options.Context,
		AllowExecCredential: options.AllowExecCredential,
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
	sort.SliceStable(findings, func(left, right int) bool {
		if findings[left].Severity.Rank() != findings[right].Severity.Rank() {
			return findings[left].Severity.Rank() > findings[right].Severity.Rank()
		}
		leftKey := findings[left].RuleID + "\x00" + findings[left].Resource.Kind + "\x00" + findings[left].Resource.Namespace + "\x00" + findings[left].Resource.Name + "\x00" + findings[left].Fingerprint
		rightKey := findings[right].RuleID + "\x00" + findings[right].Resource.Kind + "\x00" + findings[right].Resource.Namespace + "\x00" + findings[right].Resource.Name + "\x00" + findings[right].Fingerprint
		return leftKey < rightKey
	})
	result := domain.ScanResult{State: state, Findings: findings}
	if reporter, ok := scanner.Rules.(CoverageReporter); ok {
		result.Coverage = countCoverage(reporter.Coverage(state), findings)
	}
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
