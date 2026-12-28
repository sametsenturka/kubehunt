package web

import (
	"context"
	"crypto/tls"
	"embed"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/ai"
	"github.com/sametsenturka/kubehunt/internal/app"
	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/cloud"
	kubeclient "github.com/sametsenturka/kubehunt/internal/kube/client"
	"github.com/sametsenturka/kubehunt/internal/notify"
	"github.com/sametsenturka/kubehunt/internal/schedule"
	"github.com/sametsenturka/kubehunt/internal/store"
	"github.com/sametsenturka/kubehunt/internal/work"
)

const (
	DefaultListenAddress = "127.0.0.1:8080"
	shutdownTimeout      = 5 * time.Second
	dayInterval          = 24 * time.Hour
)

//go:embed templates/*.html static/* openapi.json
var embeddedFiles embed.FS

// Options configures the console.
type Options struct {
	Listen string
	// Scan holds the settings of the only cluster. Clusters replaces it.
	Scan     app.ScanOptions
	Clusters []Cluster
	// AuditLog is the log file of the API server of the only cluster.
	AuditLog string
	// Schedule and Timezone repeat the scan of every cluster that has no
	// schedule of its own. Timezone is also the zone of dates in the console.
	Schedule, Timezone string
	// Data is the directory of the database. An empty one keeps the history in
	// memory only.
	Data string

	// SignIn turns on accounts. Every address that is not a loopback address
	// needs it, together with a certificate.
	SignIn           bool
	Certificate, Key string
	ExternalURL      string
	// NotifyInternal are the targets of notifications that may be internal.
	NotifyInternal []string
	// NotifySecrets is the directory of the secrets of channels.
	NotifySecrets string
	// ExportDir is the directory for the files of connections. Without one, no
	// connection can write a file.
	ExportDir string
	// Chromium is a browser that makes PDF files. Without one, reports are HTML
	// files that a person can print.
	Chromium               string
	OIDC                   auth.OIDCConfig
	OIDCGroups             map[string]store.Role
	DisablePasswordSignIns bool

	// Multi-cloud scanning settings.
	CloudSecretsDir    string
	SecretsKey         string
	CloudKMS           cloud.KMSWrapper
	CloudControlPlanes map[string]app.CloudControlPlane
	CloudCollectors    map[string]app.CloudCollector
	CloudTokens        kubeclient.CloudTokenMinter
	CloudAccountsYAML  []store.CloudAccount
}

// Cluster is one cluster that the console scans.
type Cluster struct {
	Name               string
	Scan               app.ScanOptions
	Schedule, Timezone string
	// AuditLog is the log file of its API server, if this computer has it.
	AuditLog string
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
	if err := server.run(ctx, options); err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	return nil
}

func (server *Server) run(parent context.Context, options Options) (err error) {
	if err := validateListen(options); err != nil {
		return err
	}
	zone, err := time.LoadLocation(options.Timezone)
	if err != nil {
		return fmt.Errorf("time zone %q is not known", options.Timezone)
	}
	database, err := store.Open(parent, options.Data)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, database.Close()) }()

	ctx, stop := context.WithCancel(parent)
	defer stop()
	console, err := newConsole(ctx, database, server.Analyzer)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, console.shelf.close()) }()
	if options.Chromium != "" {
		if console.printer, err = newPrinter(options.Chromium); err != nil {
			return fmt.Errorf("--chromium: %w", err)
		}
	}
	console.zone, console.watcher.Zone = zone, zone
	console.watcher.Address = strings.TrimSuffix(options.ExternalURL, "/")
	if console.queue.Sender.Allowed, err = notify.ParseAllowed(options.NotifyInternal); err != nil {
		return fmt.Errorf("--notify-internal: %w", err)
	}
	if options.NotifySecrets != "" {
		console.queue.Sender.Secrets.Directory = options.NotifySecrets
	}
	if options.ExportDir != "" {
		if info, err := os.Stat(options.ExportDir); err != nil || !info.IsDir() {
			return fmt.Errorf("--export-dir: %q is not a directory", options.ExportDir)
		}
	}
	console.connections.Exports, console.connections.Address = options.ExportDir, console.watcher.Address
	if err := errors.Join(database.InterruptScans(ctx), database.InterruptInvestigations(ctx)); err != nil {
		return err
	}
	if err := console.configure(server.Scanner, options); err != nil {
		return err
	}
	if err := console.configureCloud(options, server.Scanner); err != nil {
		return err
	}
	if options.SignIn {
		if console.signIn, err = newSignIn(ctx, console, options); err != nil {
			return err
		}
	} else {
		console.localOnly = true
	}

	listener, err := net.Listen("tcp", options.Listen)
	if err != nil {
		return fmt.Errorf("listen on %q: %w", options.Listen, err)
	}
	defer listener.Close()
	httpServer := &http.Server{
		Handler:           console.handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
	}
	address := listenerURL(listener.Addr(), options.Certificate != "")
	if _, err := fmt.Fprintf(server.Output, "KubeHunt web dashboard: %s\nPress Ctrl+C to stop.\n", address); err != nil {
		return fmt.Errorf("print dashboard address: %w", err)
	}
	if database.Path() != "" {
		fmt.Fprintf(server.Output, "Scan history: %s\n", database.Path())
	} else {
		fmt.Fprintln(server.Output, "Scan history is kept in memory and ends with this process.")
	}

	console.scans.Go(func() { console.scheduler.Loop(ctx) })
	console.scans.Go(func() { console.maintain(ctx) })
	console.scans.Go(func() { console.keepTargets(ctx) })
	console.scans.Go(func() { console.watcher.Loop(ctx) })
	console.scans.Go(func() { console.queue.Loop(ctx) })
	console.scans.Go(func() { console.connections.Loop(ctx) })
	console.scans.Go(func() { console.detect.Loop(ctx) })
	console.scans.Go(func() { console.makeReports(ctx) })
	console.firstScans()
	serveErrors := make(chan error, 1)
	go func() {
		if options.Certificate != "" {
			serveErrors <- httpServer.ServeTLS(listener, options.Certificate, options.Key)
			return
		}
		serveErrors <- httpServer.Serve(listener)
	}()

	select {
	case err := <-serveErrors:
		stop()
		console.scans.Wait()
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("HTTP server: %w", err)
		}
		return nil
	case <-ctx.Done():
	}
	// The scans end first, so that their records are complete.
	shutdownContext, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := httpServer.Shutdown(shutdownContext); err != nil {
		_ = httpServer.Close()
		console.scans.Wait()
		return fmt.Errorf("shut down HTTP server: %w", err)
	}
	console.scans.Wait()
	if err := <-serveErrors; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("HTTP server: %w", err)
	}
	return nil
}

// validateListen refuses to put a console without protection on a network.
func validateListen(options Options) error {
	host, port, err := net.SplitHostPort(options.Listen)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", options.Listen, err)
	}
	if number, err := strconv.Atoi(port); err != nil || number < 0 || number > 65535 {
		return fmt.Errorf("listen address %q has an invalid port", options.Listen)
	}
	if (options.Certificate == "") != (options.Key == "") {
		return errors.New("TLS needs both --tls-cert and --tls-key")
	}
	if options.ExternalURL != "" {
		address, err := url.Parse(options.ExternalURL)
		if err != nil || address.Host == "" || address.Scheme != "https" && address.Scheme != "http" || strings.Trim(address.Path, "/") != "" {
			return fmt.Errorf("external URL %q must look like https://kubehunt.example.com", options.ExternalURL)
		}
		if address.Scheme == "http" && !loopbackHost(address.Host) {
			return errors.New("the external URL must use https")
		}
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	if !options.SignIn {
		return fmt.Errorf("listen address %q must use a literal loopback IP, unless --auth and TLS are on", options.Listen)
	}
	if options.Certificate == "" {
		return fmt.Errorf("listen address %q can be reached from the network, so it needs --tls-cert and --tls-key", options.Listen)
	}
	return nil
}

func listenerURL(address net.Addr, secure bool) string {
	scheme := "http://"
	if secure {
		scheme = "https://"
	}
	host, port, err := net.SplitHostPort(address.String())
	if err != nil {
		return scheme + address.String()
	}
	return scheme + net.JoinHostPort(host, port)
}

// configure adds the clusters with their history and their schedules.
func (console *console) configure(scanner app.ClusterScanner, options Options) error {
	clusters := options.Clusters
	if len(clusters) == 0 {
		name := app.ContextName(options.Scan)
		clusters = []Cluster{{Name: name, Scan: options.Scan, AuditLog: options.AuditLog}}
	}
	var schedules []store.Schedule
	for _, item := range clusters {
		target, err := console.addTarget(item.Name, scanner, item.Scan)
		if err != nil {
			return err
		}
		if err := target.restore(console.root); err != nil {
			return fmt.Errorf("load the last scan of %q: %w", item.Name, err)
		}
		if item.AuditLog != "" {
			if console.detect.Files == nil {
				console.detect.Files = map[string]string{}
			}
			console.detect.Files[item.Name] = item.AuditLog
		}
		text, zone := item.Schedule, item.Timezone
		if text == "" {
			text = options.Schedule
		}
		if zone == "" {
			zone = options.Timezone
		}
		if text == "" {
			continue
		}
		expression, err := schedule.Parse(text, zone)
		if err != nil {
			return fmt.Errorf("schedule of %q: %w", item.Name, err)
		}
		schedules = append(schedules, store.Schedule{
			Target: item.Name, Expression: text, Timezone: zone, Namespaces: item.Scan.Namespaces, Images: item.Scan.Images.Enabled, Code: item.Scan.CodePath != "",
			NextRun: console.scheduler.Plan(expression, console.now()),
		})
	}
	return console.database.Write(console.root, func(tx *store.Tx) error { return tx.ReplaceManagedSchedules(schedules) })
}

// firstScans scans every cluster without fresh data, so the console is useful
// right after the start.
func (console *console) firstScans() {
	schedules, err := console.database.Schedules(console.root)
	if err != nil {
		slog.Error("cannot read the schedules", "error", err)
	}
	for _, target := range console.targets {
		health := console.health(target.name, target.snapshot().CompletedAt, schedules)
		if health.Scheduled && !health.Stale && target.snapshot().Result != nil {
			continue
		}
		target.StartScan()
	}
}

// maintain removes old records and refreshes the vulnerability data once a day.
func (console *console) maintain(ctx context.Context) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	var expired time.Time
	refreshed := console.database.Now()
	for {
		now := console.database.Now()
		if now.Sub(expired) >= dayInterval {
			if err := console.database.Expire(ctx); err != nil && ctx.Err() == nil {
				slog.Error("cannot remove old records", "error", err)
			}
			if err := console.expireReports(ctx); err != nil && ctx.Err() == nil {
				slog.Error("cannot remove old reports", "error", err)
			}
			expired = now
		}
		if now.Sub(refreshed) >= dayInterval {
			console.refreshVulnerabilities(ctx)
			refreshed = now
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// keepTargets ends mutes and moves targets when their time comes. It first gives
// a target to findings that an older version recorded.
func (console *console) keepTargets(ctx context.Context) {
	if err := console.database.Write(ctx, work.Refresh); err != nil && ctx.Err() == nil {
		slog.Error("cannot apply the rules and targets", "error", err)
	}
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		if err := console.database.Write(ctx, func(tx *store.Tx) error {
			_, err := work.Advance(tx)
			return err
		}); err != nil && ctx.Err() == nil {
			slog.Error("cannot update mutes and targets", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (console *console) refreshVulnerabilities(ctx context.Context) {
	directories := map[string]bool{}
	for _, target := range console.targets {
		options := target.scanOptions.Images
		if !options.Enabled || options.Offline || directories[options.DatabaseDir] {
			continue
		}
		directories[options.DatabaseDir] = true
		if err := app.RefreshVulnerabilities(ctx, options); err != nil && ctx.Err() == nil {
			slog.Error("cannot refresh the vulnerability data", "error", err)
			if err := console.database.Write(ctx, func(tx *store.Tx) error {
				return tx.AddSystemEvent(store.SystemEvent{Type: "vulnerabilities.stale", Level: "warning", Subject: "vulnerability data", Message: "The daily download of vulnerability data failed. Scans use the older data and show its date. " + err.Error()})
			}); err != nil {
				slog.Error("cannot record a system event", "error", err)
			}
		}
	}
}
