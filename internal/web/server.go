package web

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/sametsenturka/kubehunt/internal/ai"
	"github.com/sametsenturka/kubehunt/internal/app"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/report/terminal"
	"github.com/sametsenturka/kubehunt/internal/workflow"
)

const (
	DefaultListenAddress = "127.0.0.1:8080"
	shutdownTimeout      = 5 * time.Second
	maxFormBodyBytes     = 8 << 10
)

//go:embed templates/*.html static/*
var embeddedFiles embed.FS

type Options struct {
	Listen string
	Scan   app.ScanOptions
}

type Server struct {
	Scanner  app.ClusterScanner
	Analyzer ai.Analyzer
	Output   io.Writer
}

func NewServer(scanner app.ClusterScanner, output io.Writer) *Server {
	return &Server{Scanner: scanner, Analyzer: ai.NewOpenAICompatibleClient(), Output: output}
}

func (server *Server) Run(ctx context.Context, options Options) error {
	if server == nil || server.Scanner == nil {
		return fmt.Errorf("serve: scanner is not configured")
	}
	if server.Output == nil {
		return fmt.Errorf("serve: output writer is nil")
	}
	if ctx == nil {
		return fmt.Errorf("serve: context is nil")
	}
	if options.Listen == "" {
		options.Listen = DefaultListenAddress
	}
	if err := validateListenAddress(options.Listen); err != nil {
		return fmt.Errorf("serve: %w", err)
	}

	listener, err := net.Listen("tcp", options.Listen)
	if err != nil {
		return fmt.Errorf("serve: listen on %q: %w", options.Listen, err)
	}
	defer listener.Close()

	dashboard, err := newDashboardWithAnalyzer(ctx, server.Scanner, server.Analyzer, options.Scan)
	if err != nil {
		return fmt.Errorf("serve: initialize web dashboard: %w", err)
	}

	httpServer := &http.Server{
		Handler:           dashboard.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	address := listenerURL(listener.Addr())
	if _, err := fmt.Fprintf(server.Output, "KubeHunt web dashboard: %s\nPress Ctrl+C to stop.\n", address); err != nil {
		return fmt.Errorf("serve: print dashboard address: %w", err)
	}

	dashboard.StartScan()
	serveErrors := make(chan error, 1)
	go func() {
		serveErrors <- httpServer.Serve(listener)
	}()

	select {
	case err := <-serveErrors:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serve: HTTP server: %w", err)
		}
		return nil
	case <-ctx.Done():
		shutdownContext, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := httpServer.Shutdown(shutdownContext); err != nil {
			_ = httpServer.Close()
			return fmt.Errorf("serve: shut down HTTP server: %w", err)
		}
		if err := <-serveErrors; err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serve: HTTP server: %w", err)
		}
		return nil
	}
}

func validateListenAddress(address string) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", address, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("listen address %q must use a literal loopback IP", address)
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 0 || portNumber > 65535 {
		return fmt.Errorf("listen address %q has an invalid port", address)
	}
	return nil
}

func listenerURL(address net.Addr) string {
	host, port, err := net.SplitHostPort(address.String())
	if err != nil {
		return "http://" + address.String()
	}
	return "http://" + net.JoinHostPort(host, port)
}

type dashboard struct {
	rootContext context.Context
	scanner     app.ClusterScanner
	scanOptions app.ScanOptions
	analyzer    ai.Analyzer
	template    *template.Template
	static      fs.FS
	csrfToken   string

	mu             sync.RWMutex
	state          dashboardState
	workflowRun    *workflow.Run
	workflowCancel context.CancelFunc
}

type dashboardState struct {
	ScanRevision      uint64
	PathVerifications map[int]verificationView
	Verifying         bool
	AIRevision        uint64
	Verifications     map[int]verificationView
	Scanning          bool
	Attempted         bool
	Result            *domain.ScanResult
	TerminalOutput    string
	AIAnalyzing       bool
	AIPaths           []ai.AttackPath
	AIError           string
	LastError         string
	StartedAt         time.Time
	CompletedAt       time.Time
}

func newDashboard(ctx context.Context, scanner app.ClusterScanner, options app.ScanOptions) (*dashboard, error) {
	return newDashboardWithAnalyzer(ctx, scanner, ai.NewOpenAICompatibleClient(), options)
}

func newDashboardWithAnalyzer(ctx context.Context, scanner app.ClusterScanner, analyzer ai.Analyzer, options app.ScanOptions) (*dashboard, error) {
	if ctx == nil {
		return nil, fmt.Errorf("context is nil")
	}
	if scanner == nil {
		return nil, fmt.Errorf("scanner is nil")
	}
	if analyzer == nil {
		return nil, fmt.Errorf("AI analyzer is nil")
	}
	tmpl, err := template.New("index.html").Funcs(template.FuncMap{
		"text":              displayText,
		"upper":             severityLabel,
		"resource":          resourceLabel,
		"pathNode":          pathNodeLabel,
		"verificationLabel": verificationLabel,
		"verificationClass": verificationClass,
	}).ParseFS(embeddedFiles, "templates/*.html")
	if err != nil {
		return nil, fmt.Errorf("parse dashboard template: %w", err)
	}
	staticFiles, err := fs.Sub(embeddedFiles, "static")
	if err != nil {
		return nil, fmt.Errorf("load embedded static files: %w", err)
	}
	token, err := randomToken()
	if err != nil {
		return nil, fmt.Errorf("create CSRF token: %w", err)
	}
	return &dashboard{
		rootContext: ctx,
		scanner:     scanner,
		scanOptions: options,
		analyzer:    analyzer,
		template:    tmpl,
		static:      staticFiles,
		csrfToken:   token,
	}, nil
}

func randomToken() (string, error) {
	value := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, value); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func (dashboard *dashboard) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/static/", http.StripPrefix("/static/", http.FileServer(http.FS(dashboard.static))))
	mux.HandleFunc("/healthz", dashboard.handleHealth)
	mux.HandleFunc("/scan", dashboard.handleScan)
	mux.HandleFunc("/ai/analyze", dashboard.handleAIAnalyze)
	mux.HandleFunc("/ai/verify", dashboard.handleVerify)
	mux.HandleFunc("/paths/verify", dashboard.handleVerify)
	mux.HandleFunc("/workflows", dashboard.handleWorkflows)
	mux.HandleFunc("/workflows/", dashboard.handleWorkflows)
	mux.HandleFunc("/", dashboard.handleIndex)
	return securityHeaders(mux)
}

func (dashboard *dashboard) StartScan() bool {
	dashboard.mu.Lock()
	if dashboard.state.Scanning || dashboard.state.AIAnalyzing || dashboard.state.Verifying {
		dashboard.mu.Unlock()
		return false
	}
	dashboard.state.Scanning = true
	dashboard.state.ScanRevision++
	dashboard.state.PathVerifications = nil
	dashboard.state.Attempted = true
	dashboard.state.LastError = ""
	dashboard.state.AIPaths = nil
	dashboard.state.AIRevision++
	dashboard.state.Verifications = nil
	dashboard.state.AIError = ""
	dashboard.state.AIAnalyzing = false
	dashboard.state.StartedAt = time.Now().UTC()
	dashboard.mu.Unlock()

	go dashboard.performScan()
	return true
}

func (dashboard *dashboard) StartAIAnalysis(baseURL, model, apiKey string) error {
	dashboard.mu.Lock()
	if dashboard.state.Verifying || dashboard.state.Scanning || dashboard.state.Result == nil || dashboard.state.TerminalOutput == "" {
		dashboard.mu.Unlock()
		return errors.New("a completed scan is required before AI analysis")
	}
	if dashboard.state.AIAnalyzing {
		dashboard.mu.Unlock()
		return errors.New("AI analysis is already running")
	}
	terminalOutput := dashboard.state.TerminalOutput
	dashboard.state.AIAnalyzing = true
	dashboard.state.AIRevision++
	dashboard.state.Verifications = nil
	dashboard.state.AIError = ""
	dashboard.mu.Unlock()

	go dashboard.performAIAnalysis(ai.Request{
		BaseURL:        baseURL,
		Model:          model,
		APIKey:         apiKey,
		TerminalOutput: terminalOutput,
	})
	return nil
}

func (dashboard *dashboard) performAIAnalysis(request ai.Request) {
	response, err := dashboard.analyzer.Analyze(dashboard.rootContext, request)
	dashboard.mu.Lock()
	defer dashboard.mu.Unlock()
	dashboard.state.AIAnalyzing = false
	if err != nil {
		dashboard.state.AIError = err.Error()
		return
	}
	dashboard.state.AIPaths = response.Paths
}

func (dashboard *dashboard) performScan() {
	result, scanErr := dashboard.scanner.Scan(dashboard.rootContext, dashboard.scanOptions)
	terminalOutput := ""
	if scanErr == nil {
		var output bytes.Buffer
		if err := (terminal.ScanReporter{}).Render(&output, result); err != nil {
			scanErr = fmt.Errorf("render terminal output: %w", err)
		} else {
			terminalOutput = output.String()
		}
	}

	dashboard.mu.Lock()
	defer dashboard.mu.Unlock()
	dashboard.state.Scanning = false
	dashboard.state.CompletedAt = time.Now().UTC()
	if scanErr != nil {
		dashboard.state.LastError = scanErr.Error()
		return
	}
	resultCopy := result
	dashboard.state.Result = &resultCopy
	dashboard.state.TerminalOutput = terminalOutput
}

func (dashboard *dashboard) snapshot() dashboardState {
	dashboard.mu.RLock()
	defer dashboard.mu.RUnlock()
	return dashboard.state
}

func (dashboard *dashboard) handleIndex(writer http.ResponseWriter, request *http.Request) {
	if request.URL.Path != "/" && request.URL.Path != "/attack-paths" {
		http.NotFound(writer, request)
		return
	}
	if request.Method != http.MethodGet {
		writer.Header().Set("Allow", http.MethodGet)
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var output bytes.Buffer
	data := newPageData(dashboard.snapshot(), dashboard.csrfToken)
	data.PathsPage = request.URL.Path == "/attack-paths"
	if err := dashboard.template.ExecuteTemplate(&output, "index.html", data); err != nil {
		http.Error(writer, "render dashboard", http.StatusInternalServerError)
		return
	}
	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = writer.Write(output.Bytes())
}

func (dashboard *dashboard) handleHealth(writer http.ResponseWriter, request *http.Request) {
	if request.URL.Path != "/healthz" {
		http.NotFound(writer, request)
		return
	}
	if request.Method != http.MethodGet {
		writer.Header().Set("Allow", http.MethodGet)
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writer.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(writer, "ok\n")
}

func (dashboard *dashboard) handleScan(writer http.ResponseWriter, request *http.Request) {
	if request.URL.Path != "/scan" {
		http.NotFound(writer, request)
		return
	}
	if request.Method != http.MethodPost {
		writer.Header().Set("Allow", http.MethodPost)
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	request.Body = http.MaxBytesReader(writer, request.Body, maxFormBodyBytes)
	if err := request.ParseForm(); err != nil {
		http.Error(writer, "invalid form", http.StatusBadRequest)
		return
	}
	providedToken := request.PostForm.Get("csrf_token")
	if subtle.ConstantTimeCompare([]byte(providedToken), []byte(dashboard.csrfToken)) != 1 {
		http.Error(writer, "invalid request token", http.StatusForbidden)
		return
	}
	dashboard.StartScan()
	http.Redirect(writer, request, "/", http.StatusSeeOther)
}

func (dashboard *dashboard) handleAIAnalyze(writer http.ResponseWriter, request *http.Request) {
	if request.URL.Path != "/ai/analyze" {
		http.NotFound(writer, request)
		return
	}
	if request.Method != http.MethodPost {
		writer.Header().Set("Allow", http.MethodPost)
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	request.Body = http.MaxBytesReader(writer, request.Body, maxFormBodyBytes)
	if err := request.ParseForm(); err != nil {
		http.Error(writer, "invalid form", http.StatusBadRequest)
		return
	}
	providedToken := request.PostForm.Get("csrf_token")
	if subtle.ConstantTimeCompare([]byte(providedToken), []byte(dashboard.csrfToken)) != 1 {
		http.Error(writer, "invalid request token", http.StatusForbidden)
		return
	}
	if request.PostForm.Get("data_egress_consent") != "yes" {
		http.Error(writer, "terminal-output data egress consent is required", http.StatusBadRequest)
		return
	}
	if err := dashboard.StartAIAnalysis(request.PostForm.Get("base_url"), request.PostForm.Get("model"), request.PostForm.Get("api_key")); err != nil {
		http.Error(writer, err.Error(), http.StatusConflict)
		return
	}
	http.Redirect(writer, request, "/attack-paths#ai-attack-paths", http.StatusSeeOther)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Cache-Control", "no-store")
		writer.Header().Set("Content-Security-Policy", "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'")
		writer.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		writer.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		writer.Header().Set("Referrer-Policy", "no-referrer")
		writer.Header().Set("X-Content-Type-Options", "nosniff")
		writer.Header().Set("X-Frame-Options", "DENY")
		next.ServeHTTP(writer, request)
	})
}

type pageData struct {
	PathsPage         bool
	ScanRevision      uint64
	PathVerifications map[int]verificationView
	Verifying         bool
	AIRevision        uint64
	Verifications     map[int]verificationView
	StatusClass       string
	StatusLabel       string
	StatusMessage     string
	Scanning          bool
	HasResult         bool
	CSRFToken         string
	Error             string
	ClusterName       string
	Context           string
	Server            string
	NamespaceScope    string
	StartedAt         string
	CompletedAt       string
	Duration          string
	Inventory         []inventoryItem
	Severity          []severityItem
	Findings          []domain.Finding
	FindingCount      int
	AttackPaths       []attackPathView
	AttackPathCount   int
	AIAnalyzing       bool
	AIPaths           []ai.AttackPath
	AIPathCount       int
	AIError           string
	TerminalOutput    string
}

// attackPathView is a presentation-only projection of a correlated finding.
// It does not traverse the graph or infer any additional relationship.
type attackPathView struct {
	RuleID       string
	Title        string
	Severity     domain.Severity
	PrimaryOWASP domain.OWASPCategory
	Start        attackPathNodeView
	Hops         []attackPathHopView
}

type attackPathNodeView struct {
	Kind  string
	Label string
}

type attackPathHopView struct {
	Relationship string
	Confidence   string
	To           attackPathNodeView
}

type inventoryItem struct {
	Kind  string
	Count int
}

type severityItem struct {
	Name  string
	Class string
	Count int
}

func newPageData(state dashboardState, csrfToken string) pageData {
	data := pageData{
		StatusClass:   "waiting",
		StatusLabel:   "Waiting",
		StatusMessage: "The first cluster scan has not started.",
		Scanning:      state.Scanning,
		CSRFToken:     csrfToken,
		Error:         state.LastError,
		StartedAt:     formatTime(state.StartedAt),
		CompletedAt:   formatTime(state.CompletedAt),
	}
	if state.Scanning {
		data.StatusClass = "running"
		data.StatusLabel = "Scanning"
		data.StatusMessage = "Collecting cluster state and evaluating deterministic rules."
	} else if state.LastError != "" {
		data.StatusClass = "failed"
		data.StatusLabel = "Scan failed"
		data.StatusMessage = "The latest scan did not complete."
	} else if state.Result != nil {
		data.StatusClass = "ready"
		data.StatusLabel = "Ready"
		data.StatusMessage = "The latest scan completed successfully."
	}
	if state.Result == nil {
		return data
	}

	result := state.Result
	data.HasResult = true
	data.ClusterName = result.State.Cluster.Name
	if data.ClusterName == "" {
		data.ClusterName = result.State.Cluster.Context
	}
	data.Context = result.State.Cluster.Context
	data.Server = serverHostname(result.State.Cluster.Server)
	data.NamespaceScope = "all namespaces"
	if len(result.State.Cluster.NamespaceScope) > 0 {
		data.NamespaceScope = strings.Join(result.State.Cluster.NamespaceScope, ", ")
	}
	data.Findings = result.Findings
	data.FindingCount = len(result.Findings)
	data.AttackPaths = attackPathViews(result.Findings)
	data.AttackPathCount = len(data.AttackPaths)
	data.TerminalOutput = state.TerminalOutput
	data.AIAnalyzing = state.AIAnalyzing
	data.AIPaths = state.AIPaths
	data.AIPathCount = len(state.AIPaths)
	data.AIError = state.AIError
	data.Verifying = state.Verifying
	data.AIRevision = state.AIRevision
	data.Verifications = state.Verifications
	data.ScanRevision = state.ScanRevision
	data.PathVerifications = state.PathVerifications
	for _, kind := range domain.InventoryKinds {
		data.Inventory = append(data.Inventory, inventoryItem{Kind: string(kind), Count: result.State.Count(kind)})
	}
	counts := map[domain.Severity]int{}
	for _, finding := range result.Findings {
		counts[finding.Severity]++
	}
	for _, severity := range []domain.Severity{domain.SeverityCritical, domain.SeverityHigh, domain.SeverityMedium, domain.SeverityLow, domain.SeverityInfo} {
		data.Severity = append(data.Severity, severityItem{Name: strings.ToUpper(string(severity)), Class: string(severity), Count: counts[severity]})
	}
	if !result.State.Cluster.StartedAt.IsZero() && !result.State.Cluster.EndedAt.IsZero() {
		data.Duration = result.State.Cluster.EndedAt.Sub(result.State.Cluster.StartedAt).Round(time.Millisecond).String()
	}
	return data
}

func attackPathViews(findings []domain.Finding) []attackPathView {
	views := make([]attackPathView, 0)
	for _, finding := range findings {
		if len(finding.AttackPath) == 0 {
			continue
		}
		view := attackPathView{
			RuleID:       finding.RuleID,
			Title:        finding.Title,
			Severity:     finding.Severity,
			PrimaryOWASP: finding.PrimaryOWASP,
			Start:        attackPathNodeViewFrom(finding.AttackPath[0].From),
			Hops:         make([]attackPathHopView, 0, len(finding.AttackPath)),
		}
		for _, step := range finding.AttackPath {
			view.Hops = append(view.Hops, attackPathHopView{
				Relationship: step.Relationship,
				Confidence:   step.Confidence,
				To:           attackPathNodeViewFrom(step.To),
			})
		}
		views = append(views, view)
	}
	return views
}

func attackPathNodeViewFrom(node domain.AttackPathNode) attackPathNodeView {
	return attackPathNodeView{Kind: node.Kind, Label: pathNodeLabel(node)}
}

func formatTime(value time.Time) string {
	if value.IsZero() {
		return ""
	}
	return value.UTC().Format(time.RFC3339)
}

func serverHostname(server string) string {
	parsed, err := url.Parse(server)
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}

func displayText(value string) string {
	return strings.Map(func(character rune) rune {
		if unicode.IsControl(character) && character != '\n' && character != '\t' {
			return -1
		}
		return character
	}, value)
}

func severityLabel(value domain.Severity) string {
	return strings.ToUpper(string(value))
}

func resourceLabel(resource domain.ResourceReference) string {
	if resource.Namespace != "" {
		return resource.Kind + "/" + resource.Namespace + "/" + resource.Name
	}
	return resource.Kind + "/" + resource.Name
}

func pathNodeLabel(node domain.AttackPathNode) string {
	if node.Resource != nil {
		return resourceLabel(*node.Resource)
	}
	name := node.Attributes["resource"]
	if name == "" {
		name = node.Attributes["url"]
	}
	if name == "" {
		return node.Kind
	}
	return node.Kind + "/" + name
}
