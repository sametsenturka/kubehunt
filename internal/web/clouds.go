package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/app"
	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/cloud"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/history"
	"github.com/sametsenturka/kubehunt/internal/schedule"
	"github.com/sametsenturka/kubehunt/internal/store"
	"github.com/sametsenturka/kubehunt/internal/version"
)

const (
	cloudsPath        = "/clouds"
	cloudAccountsPath = "/clouds/accounts"
)

// cloudAccountConfig is stored inside cloud_accounts.config_json. It contains
// only non-secret settings and env:/file: secret references.
type cloudAccountConfig struct {
	RoleArn            string            `json:"roleArn,omitempty"`
	ExternalIDRef      string            `json:"externalIdRef,omitempty"`
	AccessKeyID        string            `json:"accessKeyId,omitempty"`
	SecretAccessKeyRef string            `json:"secretAccessKeyRef,omitempty"`
	Parameters         map[string]string `json:"parameters,omitempty"`
}

func parseCloudAccountConfig(raw json.RawMessage) cloudAccountConfig {
	var cfg cloudAccountConfig
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &cfg)
	}
	return cfg
}

// configureCloud wires cloud control planes, secret sealing, and DB-enrolled
// cloud clusters. It runs once at server startup before listeners accept traffic.
func (console *console) configureCloud(options Options, scanner app.ClusterScanner) error {
	console.scanner = scanner
	console.cloudControlPlanes = options.CloudControlPlanes
	console.cloudSecretsDir = options.CloudSecretsDir
	if console.cloudSecretsDir == "" && options.Data != "" {
		console.cloudSecretsDir = filepath.Join(options.Data, "secrets")
	}
	if options.SecretsKey != "" {
		key, err := cloud.LoadMasterKey(options.SecretsKey)
		if err != nil {
			return fmt.Errorf("--secrets-key: %w", err)
		}
		console.cloudSealer = &cloud.Sealer{MasterKey: key}
	} else if options.CloudKMS != nil {
		console.cloudSealer = &cloud.Sealer{KMS: options.CloudKMS}
	}
	if sc, ok := scanner.(*app.Scanner); ok {
		if options.CloudCollectors != nil {
			sc.CloudCollectors = options.CloudCollectors
		}
		sc.CloudTokens = options.CloudTokens
	}
	if len(options.CloudAccountsYAML) > 0 {
		err := console.database.Write(console.root, func(tx *store.Tx) error {
			for _, item := range options.CloudAccountsYAML {
				item.ManagedBy = "yaml"
				if _, err := tx.UpsertYAMLCloudAccount(item); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
	}

	// Upsert static YAML cloud clusters into cloud_clusters so context snapshots
	// and UI list rows link to their standing clusterTarget by target_name.
	staticCloudTargets := false
	for _, item := range options.Clusters {
		if item.Scan.Cloud != nil {
			staticCloudTargets = true
		}
	}
	if staticCloudTargets {
		accounts, err := console.database.CloudAccounts(console.root)
		if err != nil {
			return err
		}
		err = console.database.Write(console.root, func(tx *store.Tx) error {
			for _, item := range options.Clusters {
				spec := item.Scan.Cloud
				if spec == nil {
					continue
				}
				accountID := int64(0)
				for _, a := range accounts {
					if a.Provider == spec.Provider && (accountID == 0 || (spec.Parameters != nil && spec.Parameters["accountId"] == a.ScopeID && a.ScopeID != "")) {
						accountID = a.ID
					}
				}
				if accountID == 0 {
					continue
				}
				nativeID := spec.ClusterID
				if nativeID == "" {
					nativeID = spec.Name
				}
				row, err := tx.CloudClusterByNativeID(accountID, nativeID)
				if errors.Is(err, store.ErrNotFound) {
					row = store.CloudCluster{AccountID: accountID, Provider: spec.Provider, Platform: "eks", NativeID: nativeID, Name: spec.Name, Region: spec.Region, Timezone: "UTC"}
					id, insErr := tx.SaveDiscoveredCloudCluster(row)
					if insErr != nil {
						return insErr
					}
					row, err = tx.CloudCluster(id)
					if err != nil {
						return err
					}
				} else if err != nil {
					return err
				}
				row.Enrolled, row.Enabled, row.TargetName = true, true, item.Name
				row.Schedule, row.Timezone = item.Schedule, nonEmptyString(item.Timezone, "UTC")
				row.Namespaces, row.ScanImages = item.Scan.Namespaces, item.Scan.Images.Enabled
				if err := tx.EnrollCloudCluster(row); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
	}

	// Add standing clusterTargets for cloud clusters enrolled in the database
	// that are not already represented by a static YAML cluster target.
	clusters, err := console.database.CloudClusters(console.root)
	if err != nil {
		return err
	}
	accounts, err := console.database.CloudAccounts(console.root)
	if err != nil {
		return err
	}
	byID := map[int64]store.CloudAccount{}
	for _, account := range accounts {
		byID[account.ID] = account
	}
	var schedules []store.Schedule
	existing, err := console.database.Schedules(console.root)
	if err != nil {
		return err
	}
	schedules = append(schedules, existing...)
	for _, cc := range clusters {
		if !cc.Enrolled || !cc.Enabled || cc.TargetName == "" {
			continue
		}
		account, ok := byID[cc.AccountID]
		if !ok {
			continue
		}
		duplicate := false
		for _, target := range console.targets {
			if target.name == cc.TargetName {
				duplicate = true
			}
		}
		if duplicate {
			continue
		}
		spec := console.cloudScanSpec(account, cc)
		scanOpts := app.ScanOptions{
			Namespaces: cc.Namespaces, AllowPartial: true, Cloud: &spec,
		}
		target, err := console.addTarget(cc.TargetName, scanner, scanOpts)
		if err != nil {
			return err
		}
		if err := target.restore(console.root); err != nil {
			return err
		}
		if cc.Schedule != "" {
			zone := nonEmptyString(cc.Timezone, "UTC")
			expr, err := schedule.Parse(cc.Schedule, zone)
			if err != nil {
				return fmt.Errorf("schedule of cloud cluster %q: %w", cc.Name, err)
			}
			schedules = append(schedules, store.Schedule{
				Target: cc.TargetName, Expression: cc.Schedule, Timezone: zone,
				Namespaces: cc.Namespaces, Images: cc.ScanImages,
				NextRun: console.scheduler.Plan(expr, console.now()),
			})
		}
	}
	_ = schedules
	return nil
}

func optionsTimezone(options Options, cc store.CloudCluster) string {
	if options.Timezone != "" {
		return options.Timezone
	}
	return "UTC"
}

func nonEmptyString(value, fallback string) string {
	if strings.TrimSpace(value) != "" {
		return value
	}
	return fallback
}

// cloudScanSpec builds an in-memory CloudScanSpec for one account + cluster pair.
func (console *console) cloudScanSpec(account store.CloudAccount, cc store.CloudCluster) app.CloudScanSpec {
	cfg := parseCloudAccountConfig(account.Config)
	params := map[string]string{}
	for key, value := range cfg.Parameters {
		params[key] = value
	}
	if account.ScopeID != "" {
		params["accountId"] = account.ScopeID
	}
	region := cc.Region
	if region == "" {
		region = account.DefaultRegion
	}
	return app.CloudScanSpec{
		Provider: account.Provider, ClusterID: cc.NativeID, Name: cc.Name, Region: region,
		RoleARN: cfg.RoleArn, ExternalIDRef: cfg.ExternalIDRef,
		AccessKeyID: cfg.AccessKeyID, SecretAccessKeyRef: cfg.SecretAccessKeyRef,
		CloudAccountID: account.ID, CloudClusterID: cc.ID,
		Parameters: params, SecretsDir: console.cloudSecretsDir,
	}
}

func stableCloudTargetName(cc store.CloudCluster) string {
	if cc.TargetName != "" {
		return cc.TargetName
	}
	return fmt.Sprintf("%s/%s", cc.Provider, cc.Name)
}

// startCloudClusterScan starts a background scan for a cloud cluster without
// mutating console.targets, serializing at most one scan per cloud cluster.
func (visit *visit) startCloudClusterScan(cc store.CloudCluster) (store.Scan, error) {
	account, err := visit.database.CloudAccount(visit.ctx(), cc.AccountID)
	if err != nil {
		return store.Scan{}, err
	}
	console := visit.console
	console.cloudScanMu.Lock()
	if console.cloudScans == nil {
		console.cloudScans = make(map[int64]bool)
	}
	if console.cloudScans[cc.ID] {
		console.cloudScanMu.Unlock()
		return store.Scan{}, schedule.ErrBusy
	}
	console.cloudScans[cc.ID] = true
	console.cloudScanMu.Unlock()

	targetName := stableCloudTargetName(cc)
	release := func() {
		console.cloudScanMu.Lock()
		delete(console.cloudScans, cc.ID)
		console.cloudScanMu.Unlock()
	}
	var id int64
	err = console.database.Write(visit.ctx(), func(tx *store.Tx) error {
		if cc.TargetName == "" {
			if err := tx.SetCloudClusterTargetName(cc.ID, targetName); err != nil {
				return err
			}
		}
		var err error
		if id, err = tx.StartScan(store.Scan{Target: targetName, Scope: cc.Namespaces, Trigger: "manual", Actor: visit.who.Actor.Name, Version: version.Version}); err != nil {
			return err
		}
		return tx.Audit(store.Event{Actor: visit.who.Actor, Action: visit.action, EntityType: "scan", EntityID: fmt.Sprint(id), Outcome: store.OutcomeSuccess, Changes: store.Changes{"target": set(targetName), "namespaces": set(cc.Namespaces)}})
	})
	if err != nil {
		release()
		return store.Scan{}, err
	}

	spec := console.cloudScanSpec(account, cc)
	scanner := console.scanner
	if scanner == nil {
		release()
		return store.Scan{}, refuse(http.StatusServiceUnavailable, "No cluster scanner is configured on this server.")
	}
	database := console.database
	console.scans.Go(func() {
		defer release()
		ctx, cancel := context.WithTimeout(console.root, 45*time.Minute)
		defer cancel()
		options := app.ScanOptions{Namespaces: cc.Namespaces, AllowPartial: true, Cloud: &spec}
		options.Rules = console.activeRules(ctx)
		result, scanErr := scanner.Scan(ctx, options)
		saving := context.WithoutCancel(ctx)
		var recordErr error
		if scanErr == nil {
			_, recordErr = history.Record(saving, database, id, result)
		}
		if scanErr != nil || recordErr != nil {
			finalErr := scanErr
			if finalErr == nil {
				finalErr = recordErr
			}
			message := cloud.SanitizeError(finalErr)
			_ = database.Write(saving, func(tx *store.Tx) error {
				return tx.EndScan(id, store.ScanFailed, message)
			})
		}
		console.watcher.Scanned()
		if console.connections != nil {
			console.connections.Wake()
		}
	})
	return database.Scan(visit.ctx(), id)
}

// ---------------------------------------------------------------------------
// Browser pages
// ---------------------------------------------------------------------------

type cloudOverviewView struct {
	framed
	Accounts []store.CloudAccount
	Clusters []cloudClusterRow
	Tiles    []tileView
}

type tileView struct {
	Class, URL, Label, Value, Note string
}

type cloudClusterRow struct {
	Item     store.CloudCluster
	Findings int
	HasScan  bool
	LastScan time.Time
}

func (visit *visit) handleClouds() error {
	if err := visit.whole("provider"); err != nil {
		return err
	}
	accounts, err := visit.database.CloudAccounts(visit.ctx())
	if err != nil {
		return err
	}
	clusters, err := visit.database.CloudClusters(visit.ctx())
	if err != nil {
		return err
	}
	if provider := visit.r.URL.Query().Get("provider"); provider != "" {
		if !validProvider(provider) {
			return refuse(http.StatusBadRequest, "The provider must be aws, gcp, or azure.")
		}
		clusters = slices.DeleteFunc(clusters, func(cc store.CloudCluster) bool { return cc.Provider != provider })
	}
	view := &cloudOverviewView{Accounts: accounts, Clusters: make([]cloudClusterRow, 0, len(clusters))}
	totalOpen := 0
	for _, cc := range clusters {
		row := cloudClusterRow{Item: cc}
		if cc.ClusterID != "" {
			count, err := visit.database.CountFindings(visit.ctx(), store.FindingQuery{Cluster: cc.ClusterID, Access: visit.access(), Now: visit.now})
			if err == nil {
				row.Findings = count
			}
			scans, err := visit.database.Scans(visit.ctx(), store.ScanFilter{Targets: []string{cc.TargetName}, Statuses: []string{store.ScanSucceeded}, Limit: 1})
			if err == nil && len(scans) > 0 {
				row.HasScan = true
				row.LastScan = scans[0].EndedAt
			}
		}
		view.Clusters = append(view.Clusters, row)
	}
	totalOpen = 0
	for _, row := range view.Clusters {
		totalOpen += row.Findings
	}
	canAdmin := visit.who.Can(auth.Administer)
	accountURL := cloudsPath + "#accounts"
	if canAdmin {
		accountURL = cloudAccountsPath
	}
	view.Tiles = []tileView{
		{Label: "Cloud accounts", Value: strconv.Itoa(len(accounts)), Note: "Configured read-only accounts", URL: accountURL},
		{Label: "Cloud clusters", Value: strconv.Itoa(len(view.Clusters)), Note: "Discovered clusters", URL: cloudsPath},
		{Label: "Open findings", Value: strconv.Itoa(totalOpen), Note: "Findings on scanned cloud clusters", URL: "/findings?q=provider%3Aaws&cluster=all"},
	}
	return visit.show(page{name: "clouds", menu: "clouds", title: "Cloud environments", description: "Managed Kubernetes clusters on cloud providers, scanned read-only through cloud APIs and cluster inventory."}, view)
}

type cloudAccountsView struct {
	framed
	Accounts    []cloudAccountViewRow
	SealerReady bool
	Notice      string
}

type cloudAccountViewRow struct {
	Item        store.CloudAccount
	RoleArn     string
	Credentials string
}

func (visit *visit) handleCloudAccounts() error {
	if err := visit.whole(); err != nil {
		return err
	}
	accounts, err := visit.database.CloudAccounts(visit.ctx())
	if err != nil {
		return err
	}
	view := &cloudAccountsView{Accounts: make([]cloudAccountViewRow, 0, len(accounts)), SealerReady: visit.console.cloudSealer.Available()}
	for _, account := range accounts {
		cfg := parseCloudAccountConfig(account.Config)
		row := cloudAccountViewRow{Item: account, RoleArn: cfg.RoleArn, Credentials: "instance default chain / workload identity"}
		if cfg.RoleArn != "" {
			row.Credentials = "AssumeRole " + cfg.RoleArn
		}
		view.Accounts = append(view.Accounts, row)
	}
	return visit.show(page{name: "cloud-accounts", menu: "clouds", title: "Cloud accounts", description: "Inbound read-only cloud credentials and region scope for multi-cloud scanning."}, view)
}

type cloudAccountFormView struct {
	framed
	Account     store.CloudAccount
	Config      cloudAccountConfig
	RegionsText string
	IsNew       bool
	SealerReady bool
	Clusters    []store.CloudCluster
}

func (visit *visit) handleCloudAccountNew() error {
	if err := visit.whole(); err != nil {
		return err
	}
	view := &cloudAccountFormView{Account: store.CloudAccount{Provider: "aws", DefaultRegion: "eu-north-1", Enabled: true, AuthMethod: "default-chain"}, IsNew: true, RegionsText: "eu-north-1", SealerReady: visit.console.cloudSealer.Available()}
	return visit.show(page{name: "cloud-account-form", menu: "clouds", title: "Add cloud account", description: "Register a cloud account with read-only access. Secrets use env:/file: references or encrypted storage."}, view)
}

func (visit *visit) handleCloudAccountDetail() error {
	if err := visit.whole(); err != nil {
		return err
	}
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	account, err := visit.database.CloudAccount(visit.ctx(), id)
	if err != nil {
		return err
	}
	cfg := parseCloudAccountConfig(account.Config)
	clusters, err := visit.database.CloudClusters(visit.ctx())
	if err != nil {
		return err
	}
	clusters = slices.DeleteFunc(clusters, func(cc store.CloudCluster) bool { return cc.AccountID != account.ID })
	view := &cloudAccountFormView{Account: account, Config: cfg, IsNew: false, SealerReady: visit.console.cloudSealer.Available(), Clusters: clusters}
	view.RegionsText = strings.Join(account.Regions, ", ")
	return visit.show(page{name: "cloud-account-form", menu: "clouds", title: "Cloud account", description: "Cloud account settings, test connection, cluster discovery, and enrollment."}, view)
}

func (visit *visit) handleCloudClusterDetail() error {
	if err := visit.whole(); err != nil {
		return err
	}
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	cc, err := visit.database.CloudCluster(visit.ctx(), id)
	if err != nil {
		return err
	}
	view := &cloudClusterDetailView{Item: cc}
	if cc.ClusterID != "" {
		count, err := visit.database.CountFindings(visit.ctx(), store.FindingQuery{Cluster: cc.ClusterID, Access: visit.access(), Now: visit.now})
		if err == nil {
			view.Findings = count
		}
	}
	if ctx, scanID, err := visit.database.LatestCloudScanContext(visit.ctx(), cc.ID); err == nil {
		view.HasContext = true
		view.ScanID = scanID
		view.Context = &ctx
	}
	account, err := visit.database.CloudAccount(visit.ctx(), cc.AccountID)
	if err == nil {
		view.AccountName = account.Name
	}
	return visit.show(page{name: "cloud-cluster", menu: "clouds", title: cc.Name, description: "Cloud cluster posture, coverage, and discovered configuration."}, view)
}

type cloudClusterDetailView struct {
	framed
	Item        store.CloudCluster
	AccountName string
	Findings    int
	HasContext  bool
	ScanID      int64
	Context     *domain.CloudState
}

// ---------------------------------------------------------------------------
// Browser POST actions (CSRF-protected, audited via visit.change / target tx)
// ---------------------------------------------------------------------------

func (visit *visit) handleCreateCloudAccount() error {
	if err := visit.whole(); err != nil {
		return err
	}
	account, err := visit.accountFromForm(0)
	if err != nil {
		return err
	}
	account.CreatedBy = visit.who.Actor.Name
	var id int64
	err = visit.changeNamed("cloud_account", func() string { return fmt.Sprint(id) }, cloudAccountAuditChanges(account), func(tx *store.Tx) error {
		var err error
		id, err = tx.CreateCloudAccount(account)
		return err
	})
	if err != nil {
		return err
	}
	return visit.redirect(cloudAccountsPath+"/"+strconv.FormatInt(id, 10), "saved")
}

func (visit *visit) handleUpdateCloudAccount() error {
	if err := visit.whole(); err != nil {
		return err
	}
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	existing, err := visit.database.CloudAccount(visit.ctx(), id)
	if err != nil {
		return err
	}
	if existing.ManagedBy == "yaml" {
		return refuse(http.StatusConflict, "This cloud account is defined in the server's YAML configuration file. Edit the config file to change it.")
	}
	account, err := visit.accountFromForm(id)
	if err != nil {
		return err
	}
	account.Version, err = strconv.Atoi(visit.form("version"))
	if err != nil || account.Version <= 0 {
		return refuse(http.StatusBadRequest, "The account version is missing or invalid.")
	}
	err = visit.change("cloud_account", strconv.FormatInt(id, 10), cloudAccountAuditChanges(account), func(tx *store.Tx) error {
		return tx.UpdateCloudAccount(account)
	})
	if err != nil {
		return err
	}
	return visit.redirect(cloudAccountsPath+"/"+strconv.FormatInt(id, 10), "saved")
}

func (visit *visit) handleDeleteCloudAccount() error {
	if err := visit.whole(); err != nil {
		return err
	}
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	existing, err := visit.database.CloudAccount(visit.ctx(), id)
	if err != nil {
		return err
	}
	if visit.form("confirm") != existing.Name {
		return refuse(http.StatusBadRequest, "Type the exact account name to confirm deletion.")
	}
	if visit.cloudAccountScanning(id) {
		return refuse(http.StatusConflict, "A scan is running for a cluster on this account. Stop or wait for it first.")
	}
	err = visit.change("cloud_account", strconv.FormatInt(id, 10), store.Changes{"name": set(existing.Name), "provider": set(existing.Provider)}, func(tx *store.Tx) error {
		return tx.DeleteCloudAccount(id)
	})
	if err != nil {
		return err
	}
	return visit.redirect(cloudAccountsPath, "deleted")
}

func (visit *visit) handleTestCloudAccount() error {
	if err := visit.whole(); err != nil {
		return err
	}
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	account, err := visit.database.CloudAccount(visit.ctx(), id)
	if err != nil {
		return err
	}
	checks, summary, status := visit.runCloudPreflight(account)
	err = visit.change("cloud_account", strconv.FormatInt(id, 10), store.Changes{"count": set(len(checks))}, func(tx *store.Tx) error {
		return tx.SetCloudAccountTest(account.ID, status, summary)
	})
	if err != nil {
		return err
	}
	if status == "ok" {
		return visit.redirect(cloudAccountsPath+"/"+strconv.FormatInt(id, 10), "tested")
	}
	return visit.redirect(cloudAccountsPath+"/"+strconv.FormatInt(id, 10)+"?test="+status, "")
}

func (visit *visit) handleDiscoverCloudAccount() error {
	if err := visit.whole(); err != nil {
		return err
	}
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	account, err := visit.database.CloudAccount(visit.ctx(), id)
	if err != nil {
		return err
	}
	if _, err := visit.discoverAndSaveCloudClusters(account); err != nil {
		return err
	}
	return visit.redirect(cloudAccountsPath+"/"+strconv.FormatInt(id, 10), "saved")
}

func (visit *visit) handleEnrollCloudCluster() error {
	if err := visit.whole(); err != nil {
		return err
	}
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	cc, err := visit.database.CloudCluster(visit.ctx(), id)
	if err != nil {
		return err
	}
	cc.Enrolled = true
	cc.Enabled = visit.form("enabled") != "no"
	if scheduleText := visit.form("schedule"); scheduleText != "" {
		zone := nonEmptyString(visit.form("timezone"), "UTC")
		if _, err := schedule.Parse(scheduleText, zone); err != nil {
			return refuse(http.StatusBadRequest, "Schedule is not valid: %v", err)
		}
		cc.Schedule, cc.Timezone = scheduleText, zone
	}
	cc.TargetName = stableCloudTargetName(cc)
	err = visit.change("cloud_cluster", strconv.FormatInt(id, 10), store.Changes{"enabled": set(cc.Enabled), "expression": set(cc.Schedule)}, func(tx *store.Tx) error {
		return tx.EnrollCloudCluster(cc)
	})
	if err != nil {
		return err
	}
	return visit.redirect("/clouds/clusters/"+strconv.FormatInt(id, 10), "saved")
}

func (visit *visit) handleScanCloudCluster() error {
	if err := visit.whole(); err != nil {
		return err
	}
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	cc, err := visit.database.CloudCluster(visit.ctx(), id)
	if err != nil {
		return err
	}
	if _, err := visit.startCloudClusterScan(cc); errors.Is(err, schedule.ErrBusy) {
		return refuse(http.StatusConflict, "A scan for this cluster is already running")
	} else if err != nil {
		return err
	}
	return visit.redirect("/clouds/clusters/"+strconv.FormatInt(id, 10), "scan")
}

func (visit *visit) cloudAccountScanning(accountID int64) bool {
	clusters, err := visit.database.CloudClusters(visit.ctx())
	if err != nil {
		return false
	}
	visit.console.cloudScanMu.Lock()
	defer visit.console.cloudScanMu.Unlock()
	for _, cc := range clusters {
		if cc.AccountID == accountID && visit.console.cloudScans[cc.ID] {
			return true
		}
	}
	return false
}

func (visit *visit) runCloudPreflight(account store.CloudAccount) ([]app.CloudPreflightCheck, string, string) {
	plane := visit.console.cloudControlPlanes[account.Provider]
	if plane == nil {
		return []app.CloudPreflightCheck{{Capability: account.Provider + ".connect", OK: false, Detail: "No cloud control-plane client is configured on this server for provider " + account.Provider + "."}}, "Cloud provider client not configured", "failed"
	}
	ctx, cancel := context.WithTimeout(visit.ctx(), 20*time.Second)
	defer cancel()
	spec := visit.console.cloudScanSpec(account, store.CloudCluster{Provider: account.Provider, Region: account.DefaultRegion})
	checks, err := plane.Preflight(ctx, spec)
	checks = nonNilChecks(checks)
	if err != nil {
		return checks, cloud.SanitizeError(err), "failed"
	}
	okCount := 0
	for _, c := range checks {
		if c.OK {
			okCount++
		}
	}
	status := "ok"
	if okCount == 0 {
		status = "failed"
	} else if okCount < len(checks) {
		status = "partial"
	}
	return checks, fmt.Sprintf("%d of %d checks passed", okCount, len(checks)), status
}

func (visit *visit) accountFromForm(id int64) (store.CloudAccount, error) {
	name := visit.form("name")
	provider := visit.form("provider")
	if name == "" || len(name) > 100 {
		return store.CloudAccount{}, refuse(http.StatusBadRequest, "Name is required and must be at most 100 characters.")
	}
	if !validProvider(provider) {
		return store.CloudAccount{}, refuse(http.StatusBadRequest, "Provider must be aws, gcp, or azure.")
	}
	method := visit.form("auth_method")
	if method == "" {
		method = "default-chain"
	}
	roleArn := visit.form("role_arn")
	externalIDRef := visit.form("external_id_ref")
	secretKeyRef := visit.form("secret_access_key_ref")
	accessKeyID := visit.form("access_key_id")
	if provider == "aws" && method == "role-assume" && roleArn == "" {
		return store.CloudAccount{}, refuse(http.StatusBadRequest, "role_arn is required for role-assume authentication.")
	}
	for label, ref := range map[string]string{"external_id_ref": externalIDRef, "secret_access_key_ref": secretKeyRef} {
		if ref != "" && !strings.HasPrefix(ref, "env:") && !strings.HasPrefix(ref, "file:") {
			return store.CloudAccount{}, refuse(http.StatusBadRequest, "%s must be an env:NAME or file:NAME reference, not a raw secret.", label)
		}
	}
	var regions []string
	for _, part := range strings.Split(visit.form("regions"), ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			regions = append(regions, part)
		}
	}
	if len(regions) == 0 {
		regions = []string{}
	}
	cfg := cloudAccountConfig{RoleArn: roleArn, ExternalIDRef: externalIDRef, AccessKeyID: accessKeyID, SecretAccessKeyRef: secretKeyRef}
	enabled := visit.form("enabled") != "no" && visit.form("enabled") != "false"
	if id == 0 && visit.form("enabled") == "" {
		enabled = true
	}
	return store.CloudAccount{
		ID: id, Name: name, Provider: provider, ManagedBy: "db", AuthMethod: method,
		ScopeID: visit.form("scope_id"), DefaultRegion: visit.form("default_region"),
		Regions: regions, Config: encodeConfig(cfg), Enabled: enabled, LastTestStatus: "never",
	}, nil
}

func cloudAccountAuditChanges(account store.CloudAccount) store.Changes {
	return store.Changes{"name": set(account.Name), "provider": set(account.Provider), "enabled": set(account.Enabled)}
}

func encodeConfig(cfg cloudAccountConfig) json.RawMessage {
	data, _ := json.Marshal(cfg)
	return data
}

func validProvider(provider string) bool {
	return provider == "aws" || provider == "gcp" || provider == "azure"
}

func nonNilChecks(checks []app.CloudPreflightCheck) []app.CloudPreflightCheck {
	if checks == nil {
		return []app.CloudPreflightCheck{}
	}
	return checks
}
