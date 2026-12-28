package web

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/app"
	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/cloud"
	"github.com/sametsenturka/kubehunt/internal/schedule"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// cloudRoutes are version 1 API addresses for multi-cloud scanning. The file
// openapi.json describes them, and a test compares both.
var cloudRoutes = []route{
	{http.MethodGet, "cloud-accounts", auth.View, "", (*visit).apiCloudAccounts},
	{http.MethodPost, "cloud-accounts", auth.Administer, "cloud_account.create", (*visit).apiCreateCloudAccount},
	{http.MethodGet, "cloud-accounts/{id}", auth.View, "", (*visit).apiCloudAccount},
	{http.MethodPut, "cloud-accounts/{id}", auth.Administer, "cloud_account.update", (*visit).apiUpdateCloudAccount},
	{http.MethodDelete, "cloud-accounts/{id}", auth.Administer, "cloud_account.delete", (*visit).apiDeleteCloudAccount},
	{http.MethodPost, "cloud-accounts/{id}/credentials", auth.Administer, "cloud_account.credential_update", (*visit).apiSetCloudCredential},
	{http.MethodPost, "cloud-accounts/{id}/credentials/clear", auth.Administer, "cloud_account.credential_clear", (*visit).apiClearCloudCredential},
	{http.MethodPost, "cloud-accounts/{id}/test", auth.Configure, "cloud_account.test", (*visit).apiTestCloudAccount},
	{http.MethodPost, "cloud-accounts/{id}/discovery", auth.Configure, "cloud_account.discovery", (*visit).apiDiscoverCloudAccount},
	{http.MethodGet, "cloud-clusters", auth.View, "", (*visit).apiCloudClusters},
	{http.MethodGet, "cloud-clusters/{id}", auth.View, "", (*visit).apiCloudCluster},
	{http.MethodPost, "cloud-clusters/{id}/enroll", auth.Administer, "cloud_cluster.enroll", (*visit).apiEnrollCloudCluster},
	{http.MethodPost, "cloud-clusters/{id}/scan", auth.Scan, "scan.start", (*visit).apiScanCloudCluster},
	{http.MethodGet, "cloud-clusters/{id}/context", auth.View, "", (*visit).apiCloudClusterContext},
	{http.MethodGet, "cloud-clusters/{id}/evidence", auth.View, "", (*visit).apiCloudClusterEvidence},
}

// JSON projections never contain plaintext or encrypted secret material.

type cloudAccountJSON struct {
	ID              int64             `json:"id"`
	Name            string            `json:"name"`
	Provider        string            `json:"provider"`
	ManagedBy       string            `json:"managed_by"`
	AuthMethod      string            `json:"auth_method"`
	ScopeID         string            `json:"scope_id"`
	DefaultRegion   string            `json:"default_region"`
	Regions         []string          `json:"regions"`
	RoleARN         string            `json:"role_arn"`
	Enabled         bool              `json:"enabled"`
	Version         int               `json:"version"`
	SecretVersion   int               `json:"secret_version"`
	Credentials     map[string]string `json:"credentials"`
	LastTestStatus  string            `json:"last_test_status"`
	LastTestSummary string            `json:"last_test_summary"`
	CreatedAt       time.Time         `json:"created_at"`
	UpdatedAt       time.Time         `json:"updated_at"`
}

func cloudAccountView(item store.CloudAccount, storedFields []string) cloudAccountJSON {
	cfg := parseCloudAccountConfig(item.Config)
	creds := map[string]string{
		"aws.externalId":      refSource(cfg.ExternalIDRef),
		"aws.secretAccessKey": refSource(cfg.SecretAccessKeyRef),
	}
	for _, field := range storedFields {
		creds[field] = "stored-encrypted"
	}
	regions := item.Regions
	if regions == nil {
		regions = []string{}
	}
	return cloudAccountJSON{
		ID: item.ID, Name: item.Name, Provider: item.Provider, ManagedBy: item.ManagedBy,
		AuthMethod: item.AuthMethod, ScopeID: item.ScopeID, DefaultRegion: item.DefaultRegion,
		Regions: regions, RoleARN: cfg.RoleArn, Enabled: item.Enabled, Version: item.Version,
		SecretVersion: item.SecretVersion, Credentials: creds, LastTestStatus: item.LastTestStatus,
		LastTestSummary: item.LastTestSummary, CreatedAt: item.CreatedAt, UpdatedAt: item.UpdatedAt,
	}
}

func refSource(ref string) string {
	if strings.HasPrefix(ref, "env:") {
		return "env"
	}
	if strings.HasPrefix(ref, "file:") {
		return "file"
	}
	return "none"
}

type cloudAccountInput struct {
	Name               string   `json:"name"`
	Provider           string   `json:"provider"`
	AuthMethod         string   `json:"auth_method"`
	ScopeID            string   `json:"scope_id"`
	DefaultRegion      string   `json:"default_region"`
	Regions            []string `json:"regions"`
	RoleArn            string   `json:"role_arn"`
	ExternalIDRef      string   `json:"external_id_ref"`
	AccessKeyID        string   `json:"access_key_id"`
	SecretAccessKeyRef string   `json:"secret_access_key_ref"`
	Enabled            *bool    `json:"enabled"`
	Version            int      `json:"version"`
}

func (visit *visit) readCloudJSON(target any) error {
	visit.r.Body = http.MaxBytesReader(visit.w, visit.r.Body, 64<<10)
	return visit.body(target)
}

func validateCloudAccountInput(sent cloudAccountInput, provider string) (cloudAccountConfig, error) {
	if strings.TrimSpace(sent.Name) == "" || len(sent.Name) > 100 {
		return cloudAccountConfig{}, refuse(http.StatusBadRequest, "Name is required and must be at most 100 characters.")
	}
	if !validProvider(provider) {
		return cloudAccountConfig{}, refuse(http.StatusBadRequest, "Provider must be aws, gcp, or azure.")
	}
	method := nonEmptyString(sent.AuthMethod, "default-chain")
	if provider == "aws" && method != "default-chain" && method != "role-assume" && method != "static-keys" {
		return cloudAccountConfig{}, refuse(http.StatusBadRequest, "auth_method for AWS must be default-chain, role-assume, or static-keys.")
	}
	if method == "role-assume" && provider == "aws" && strings.TrimSpace(sent.RoleArn) == "" {
		return cloudAccountConfig{}, refuse(http.StatusBadRequest, "role_arn is required for role-assume authentication.")
	}
	for label, ref := range map[string]string{"external_id_ref": sent.ExternalIDRef, "secret_access_key_ref": sent.SecretAccessKeyRef} {
		if ref != "" && !strings.HasPrefix(ref, "env:") && !strings.HasPrefix(ref, "file:") {
			return cloudAccountConfig{}, refuse(http.StatusBadRequest, "%s must be an env:NAME or file:NAME reference. Store raw secrets via /credentials with server secret encryption.", label)
		}
	}
	regions := make([]string, 0, len(sent.Regions))
	seen := map[string]bool{}
	for _, r := range sent.Regions {
		r = strings.TrimSpace(r)
		if r != "" && !seen[r] {
			seen[r] = true
			regions = append(regions, r)
		}
	}
	sort.Strings(regions)
	return cloudAccountConfig{
		RoleArn: sent.RoleArn, ExternalIDRef: sent.ExternalIDRef,
		AccessKeyID: sent.AccessKeyID, SecretAccessKeyRef: sent.SecretAccessKeyRef,
	}, nil
}

type cloudCredentialInput struct {
	Field   string `json:"field"`
	Value   string `json:"value"`
	Version int    `json:"version"`
}

type cloudCredentialResultJSON struct {
	Field         string `json:"field"`
	Configured    bool   `json:"configured"`
	Source        string `json:"source"`
	SecretVersion int    `json:"secret_version"`
}

type cloudClusterJSON struct {
	ID                int64    `json:"id"`
	AccountID         int64    `json:"account_id"`
	Provider          string   `json:"provider"`
	Platform          string   `json:"platform"`
	NativeID          string   `json:"native_id"`
	Name              string   `json:"name"`
	Region            string   `json:"region"`
	KubernetesVersion string   `json:"kubernetes_version"`
	EndpointURL       string   `json:"endpoint_url"`
	PrivateEndpoint   bool     `json:"private_endpoint"`
	ClusterID         string   `json:"cluster_id"`
	KubeSystemUID     string   `json:"kube_system_uid"`
	Enrolled          bool     `json:"enrolled"`
	Enabled           bool     `json:"enabled"`
	TargetName        string   `json:"target_name"`
	Schedule          string   `json:"schedule"`
	Timezone          string   `json:"timezone"`
	Namespaces        []string `json:"namespaces"`
	ScanImages        bool     `json:"scan_images"`
	Version           int      `json:"version"`
}

func cloudClusterView(cc store.CloudCluster) cloudClusterJSON {
	namespaces := cc.Namespaces
	if namespaces == nil {
		namespaces = []string{}
	}
	return cloudClusterJSON{
		ID: cc.ID, AccountID: cc.AccountID, Provider: cc.Provider, Platform: cc.Platform,
		NativeID: cc.NativeID, Name: cc.Name, Region: cc.Region, KubernetesVersion: cc.KubernetesVersion,
		EndpointURL: cc.EndpointURL, PrivateEndpoint: cc.PrivateEndpoint, ClusterID: cc.ClusterID,
		KubeSystemUID: cc.KubeSystemUID, Enrolled: cc.Enrolled, Enabled: cc.Enabled,
		TargetName: cc.TargetName, Schedule: cc.Schedule, Timezone: cc.Timezone,
		Namespaces: namespaces, ScanImages: cc.ScanImages, Version: cc.Version,
	}
}

type cloudEnrollInput struct {
	Schedule   string   `json:"schedule"`
	Timezone   string   `json:"timezone"`
	Namespaces []string `json:"namespaces"`
	ScanImages bool     `json:"scan_images"`
	Enabled    *bool    `json:"enabled"`
	Version    int      `json:"version"`
}

type cloudTestResultJSON struct {
	Status  string                  `json:"status"`
	Summary string                  `json:"summary"`
	Checks  []appPreflightCheckJSON `json:"checks"`
}

type preflightCheckAlias = app.CloudPreflightCheck
type appPreflightCheckJSON = preflightCheckAlias

type cloudEvidenceJSON struct {
	ID             string    `json:"id"`
	CloudClusterID int64     `json:"cloud_cluster_id"`
	Source         string    `json:"source"`
	ExternalID     string    `json:"external_id"`
	Title          string    `json:"title"`
	Severity       string    `json:"severity"`
	State          string    `json:"state"`
	NativeRuleID   string    `json:"native_rule_id"`
	Stale          bool      `json:"stale"`
	ReadAt         time.Time `json:"read_at"`
}

func (visit *visit) sendCloudAccount(status int, id int64) error {
	item, err := visit.database.CloudAccount(visit.ctx(), id)
	if err != nil {
		return err
	}
	fields, err := visit.database.CloudSecretFields(visit.ctx(), id)
	if err != nil {
		return err
	}
	return visit.json(status, cloudAccountView(item, fields))
}

func (visit *visit) apiCloudAccounts() error {
	if err := visit.whole("provider", "enabled", "limit", "cursor"); err != nil {
		return err
	}
	provider := visit.r.URL.Query().Get("provider")
	if provider != "" && !validProvider(provider) {
		return refuse(http.StatusBadRequest, "The provider must be aws, gcp, or azure.")
	}
	enabledParam := visit.r.URL.Query().Get("enabled")
	if enabledParam != "" && enabledParam != "true" && enabledParam != "false" {
		return refuse(http.StatusBadRequest, "The enabled parameter must be true or false.")
	}
	limit, err := visit.pageSize()
	if err != nil {
		return err
	}
	cursor, err := visit.numberCursor()
	if err != nil {
		return err
	}
	accounts, err := visit.database.CloudAccounts(visit.ctx())
	if err != nil {
		return err
	}
	filtered := make([]store.CloudAccount, 0, len(accounts))
	for _, item := range accounts {
		if item.Draft || item.ID <= cursor {
			continue
		}
		if provider != "" && item.Provider != provider {
			continue
		}
		if enabledParam != "" && item.Enabled != (enabledParam == "true") {
			continue
		}
		filtered = append(filtered, item)
	}
	sort.Slice(filtered, func(i, j int) bool { return filtered[i].ID < filtered[j].ID })
	next := ""
	if len(filtered) > limit {
		next = strconv.FormatInt(filtered[limit-1].ID, 10)
		filtered = filtered[:limit]
	}
	rows := make([]cloudAccountJSON, 0, len(filtered))
	for _, item := range filtered {
		fields, err := visit.database.CloudSecretFields(visit.ctx(), item.ID)
		if err != nil {
			return err
		}
		rows = append(rows, cloudAccountView(item, fields))
	}
	return visit.json(http.StatusOK, list{Data: rows, Next: next})
}

func (visit *visit) apiCreateCloudAccount() error {
	var sent cloudAccountInput
	if err := visit.readCloudJSON(&sent); err != nil {
		return err
	}
	cfg, err := validateCloudAccountInput(sent, sent.Provider)
	if err != nil {
		return err
	}
	enabled := true
	if sent.Enabled != nil {
		enabled = *sent.Enabled
	}
	method := nonEmptyString(sent.AuthMethod, "default-chain")
	item := store.CloudAccount{
		Name: sent.Name, Provider: sent.Provider, ManagedBy: "db", AuthMethod: method,
		ScopeID: sent.ScopeID, DefaultRegion: sent.DefaultRegion, Regions: sent.Regions,
		Config: encodeConfig(cfg), Enabled: enabled, LastTestStatus: "never", CreatedBy: visit.who.Actor.Name,
	}
	var id int64
	err = visit.changeNamed("cloud_account", func() string { return strconv.FormatInt(id, 10) }, cloudAccountAuditChanges(item), func(tx *store.Tx) error {
		var err error
		id, err = tx.CreateCloudAccount(item)
		return err
	})
	if err != nil {
		return err
	}
	visit.w.Header().Set("Location", apiPrefix+"cloud-accounts/"+strconv.FormatInt(id, 10))
	return visit.sendCloudAccount(http.StatusCreated, id)
}

func (visit *visit) apiCloudAccount() error {
	if err := visit.whole(); err != nil {
		return err
	}
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	return visit.sendCloudAccount(http.StatusOK, id)
}

func (visit *visit) apiUpdateCloudAccount() error {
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
	var sent cloudAccountInput
	if err := visit.readCloudJSON(&sent); err != nil {
		return err
	}
	if sent.Version <= 0 {
		return refuse(http.StatusBadRequest, "Send the current version of the account in the body.")
	}
	if sent.Provider != "" && sent.Provider != existing.Provider {
		return refuse(http.StatusBadRequest, "The provider of a cloud account cannot change. Delete and create a new account instead.")
	}
	cfg, err := validateCloudAccountInput(sent, existing.Provider)
	if err != nil {
		return err
	}
	enabled := existing.Enabled
	if sent.Enabled != nil {
		enabled = *sent.Enabled
	}
	method := nonEmptyString(sent.AuthMethod, existing.AuthMethod)
	item := store.CloudAccount{
		ID: existing.ID, Name: sent.Name, AuthMethod: method, ScopeID: sent.ScopeID,
		DefaultRegion: sent.DefaultRegion, Regions: sent.Regions, Config: encodeConfig(cfg),
		Enabled: enabled, Version: sent.Version,
	}
	err = visit.change("cloud_account", strconv.FormatInt(id, 10), cloudAccountAuditChanges(item), func(tx *store.Tx) error {
		return tx.UpdateCloudAccount(item)
	})
	if err != nil {
		return err
	}
	return visit.sendCloudAccount(http.StatusOK, id)
}

func (visit *visit) apiDeleteCloudAccount() error {
	if err := visit.known("confirm"); err != nil {
		return err
	}
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	item, err := visit.database.CloudAccount(visit.ctx(), id)
	if err != nil {
		return err
	}
	if visit.r.URL.Query().Get("confirm") != item.Name {
		return refuse(http.StatusBadRequest, "Pass confirm=<exact account name> to confirm deletion.")
	}
	if item.ManagedBy == "yaml" {
		return refuse(http.StatusConflict, "This cloud account is defined in the server's YAML configuration file. Edit the config file to remove it.")
	}
	if visit.cloudAccountScanning(id) {
		return refuse(http.StatusConflict, "A scan is running for a cluster on this account. Stop or wait for it first.")
	}
	err = visit.change("cloud_account", strconv.FormatInt(id, 10), store.Changes{"name": set(item.Name), "provider": set(item.Provider)}, func(tx *store.Tx) error {
		return tx.DeleteCloudAccount(id)
	})
	if err != nil {
		return err
	}
	visit.w.WriteHeader(http.StatusNoContent)
	return nil
}

func cloudSecretFieldAllowed(provider, field string) bool {
	switch provider {
	case "aws":
		return field == "aws.externalId" || field == "aws.secretAccessKey" || field == "aws.sessionToken"
	}
	return false
}

func (visit *visit) apiSetCloudCredential() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	account, err := visit.database.CloudAccount(visit.ctx(), id)
	if err != nil {
		return err
	}
	var sent cloudCredentialInput
	if err := visit.readCloudJSON(&sent); err != nil {
		return err
	}
	if !cloudSecretFieldAllowed(account.Provider, sent.Field) {
		return refuse(http.StatusBadRequest, "Field %q is not a secret field of provider %s.", sent.Field, account.Provider)
	}
	if sent.Value == "" {
		return refuse(http.StatusBadRequest, "The secret value must not be empty.")
	}
	if visit.console.cloudSealer == nil || !visit.console.cloudSealer.Available() {
		return &problem{status: http.StatusBadRequest, message: "To store credentials in KubeHunt, configure --secrets-kms-key or --secrets-key on the server. Alternatively, reference an environment variable (env:NAME) or a file in the secrets directory (file:NAME).", fields: map[string]any{"code": "secrets_storage_disabled"}}
	}
	sealed, err := visit.console.cloudSealer.Wrap(visit.ctx(), account.ID, sent.Field, []byte(sent.Value))
	clearValue := []byte(sent.Value)
	_ = clearValue
	if err != nil {
		return refuse(http.StatusBadRequest, "Could not encrypt the secret: %s", cloud.SanitizeError(err))
	}
	version := sent.Version
	var secretVersion int
	err = visit.change("cloud_account", strconv.FormatInt(id, 10), store.Changes{"count": set(1)}, func(tx *store.Tx) error {
		var err error
		secretVersion, err = tx.SaveCloudSecret(store.SealedCloudSecret{
			AccountID: id, FieldName: sent.Field, KeyVersion: sealed.KeyVersion,
			WrapMode: sealed.WrapMode, WrappedDEK: sealed.WrappedDEK, Nonce: sealed.Nonce, Ciphertext: sealed.Ciphertext,
		}, version)
		return err
	})
	if err != nil {
		return err
	}
	return visit.json(http.StatusOK, cloudCredentialResultJSON{Field: sent.Field, Configured: true, Source: "stored-encrypted", SecretVersion: secretVersion})
}

func (visit *visit) apiClearCloudCredential() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	account, err := visit.database.CloudAccount(visit.ctx(), id)
	if err != nil {
		return err
	}
	var sent cloudCredentialInput
	if err := visit.readCloudJSON(&sent); err != nil {
		return err
	}
	if !cloudSecretFieldAllowed(account.Provider, sent.Field) {
		return refuse(http.StatusBadRequest, "Field %q is not a secret field of provider %s.", sent.Field, account.Provider)
	}
	var secretVersion int
	err = visit.change("cloud_account", strconv.FormatInt(id, 10), store.Changes{"count": set(1)}, func(tx *store.Tx) error {
		var err error
		secretVersion, err = tx.ClearCloudSecret(id, sent.Field, sent.Version)
		return err
	})
	if err != nil {
		return err
	}
	return visit.json(http.StatusOK, cloudCredentialResultJSON{Field: sent.Field, Configured: false, Source: "none", SecretVersion: secretVersion})
}

func (visit *visit) apiTestCloudAccount() error {
	if err := visit.known(); err != nil {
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
	result := cloudTestResultJSON{Status: status, Summary: summary, Checks: make([]appPreflightCheckJSON, 0, len(checks))}
	for _, c := range checks {
		result.Checks = append(result.Checks, appPreflightCheckJSON(c))
	}
	err = visit.change("cloud_account", strconv.FormatInt(id, 10), store.Changes{"count": set(len(checks))}, func(tx *store.Tx) error {
		return tx.SetCloudAccountTest(account.ID, status, summary)
	})
	if err != nil {
		return err
	}
	return visit.json(http.StatusOK, result)
}

func (visit *visit) apiDiscoverCloudAccount() error {
	if err := visit.known(); err != nil {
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
	items, err := visit.discoverAndSaveCloudClusters(account)
	if err != nil {
		return err
	}
	rows := make([]cloudClusterJSON, 0, len(items))
	for _, item := range items {
		rows = append(rows, cloudClusterView(item))
	}
	return visit.json(http.StatusOK, list{Data: rows})
}

func (visit *visit) apiCloudClusters() error {
	if err := visit.whole("provider", "cloud_account", "scope_id", "region", "enrolled", "limit", "cursor"); err != nil {
		return err
	}
	query := visit.r.URL.Query()
	provider := query.Get("provider")
	if provider != "" && !validProvider(provider) {
		return refuse(http.StatusBadRequest, "The provider must be aws, gcp, or azure.")
	}
	var accountFilter int64
	if text := query.Get("cloud_account"); text != "" {
		parsedID, parseErr := strconv.ParseInt(text, 10, 64)
		if parseErr != nil || parsedID <= 0 {
			return refuse(http.StatusBadRequest, "cloud_account must be a positive cloud account ID.")
		}
		accountFilter = parsedID
	}
	enrolledParam := query.Get("enrolled")
	if enrolledParam != "" && enrolledParam != "true" && enrolledParam != "false" {
		return refuse(http.StatusBadRequest, "The enrolled parameter must be true or false.")
	}
	limit, err := visit.pageSize()
	if err != nil {
		return err
	}
	cursor, err := visit.numberCursor()
	if err != nil {
		return err
	}
	scopeID := query.Get("scope_id")
	region := query.Get("region")
	var matchingAccountIDs map[int64]bool
	if scopeID != "" {
		accounts, err := visit.database.CloudAccounts(visit.ctx())
		if err != nil {
			return err
		}
		matchingAccountIDs = map[int64]bool{}
		for _, a := range accounts {
			if a.ScopeID == scopeID {
				matchingAccountIDs[a.ID] = true
			}
		}
	}
	clusters, err := visit.database.CloudClusters(visit.ctx())
	if err != nil {
		return err
	}
	filtered := make([]store.CloudCluster, 0, len(clusters))
	for _, cc := range clusters {
		if cc.ID <= cursor {
			continue
		}
		if provider != "" && cc.Provider != provider {
			continue
		}
		if accountFilter != 0 && cc.AccountID != accountFilter {
			continue
		}
		if matchingAccountIDs != nil && !matchingAccountIDs[cc.AccountID] {
			continue
		}
		if region != "" && cc.Region != region {
			continue
		}
		if enrolledParam != "" && cc.Enrolled != (enrolledParam == "true") {
			continue
		}
		filtered = append(filtered, cc)
	}
	sort.Slice(filtered, func(i, j int) bool { return filtered[i].ID < filtered[j].ID })
	next := ""
	if len(filtered) > limit {
		next = strconv.FormatInt(filtered[limit-1].ID, 10)
		filtered = filtered[:limit]
	}
	rows := make([]cloudClusterJSON, 0, len(filtered))
	for _, cc := range filtered {
		rows = append(rows, cloudClusterView(cc))
	}
	return visit.json(http.StatusOK, list{Data: rows, Next: next})
}

func (visit *visit) apiCloudCluster() error {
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
	return visit.json(http.StatusOK, cloudClusterView(cc))
}

func (visit *visit) apiEnrollCloudCluster() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	cc, err := visit.database.CloudCluster(visit.ctx(), id)
	if err != nil {
		return err
	}
	var sent cloudEnrollInput
	if err := visit.readCloudJSON(&sent); err != nil {
		return err
	}
	if sent.Version <= 0 {
		return refuse(http.StatusBadRequest, "Send the current version of the cloud cluster in the body.")
	}
	if sent.Schedule != "" {
		zone := nonEmptyString(sent.Timezone, "UTC")
		if _, err := schedule.Parse(sent.Schedule, zone); err != nil {
			return refuse(http.StatusBadRequest, "Schedule is not valid: %v", err)
		}
	}
	cc.Version = sent.Version
	cc.Enrolled = true
	if sent.Enabled != nil {
		cc.Enabled = *sent.Enabled
	} else {
		cc.Enabled = true
	}
	cc.Schedule, cc.Timezone = sent.Schedule, nonEmptyString(sent.Timezone, "UTC")
	cc.Namespaces = sent.Namespaces
	cc.ScanImages = sent.ScanImages
	cc.TargetName = stableCloudTargetName(cc)
	err = visit.change("cloud_cluster", strconv.FormatInt(id, 10), store.Changes{"enabled": set(cc.Enabled), "expression": set(cc.Schedule), "namespaces": set(cc.Namespaces), "images": set(cc.ScanImages)}, func(tx *store.Tx) error {
		return tx.EnrollCloudCluster(cc)
	})
	if err != nil {
		return err
	}
	updated, err := visit.database.CloudCluster(visit.ctx(), id)
	if err != nil {
		return err
	}
	return visit.json(http.StatusOK, cloudClusterView(updated))
}

func (visit *visit) apiScanCloudCluster() error {
	if err := visit.known(); err != nil {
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
	scan, err := visit.startCloudClusterScan(cc)
	if err != nil {
		if errors.Is(err, schedule.ErrBusy) {
			return refuse(http.StatusConflict, "A scan for this cluster is already running")
		}
		return err
	}
	visit.w.Header().Set("Location", apiPrefix+"scans/"+strconv.FormatInt(scan.ID, 10))
	return visit.json(http.StatusAccepted, scan)
}

func (visit *visit) apiCloudClusterContext() error {
	if err := visit.whole(); err != nil {
		return err
	}
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	if _, err := visit.database.CloudCluster(visit.ctx(), id); err != nil {
		return err
	}
	state, _, err := visit.database.LatestCloudScanContext(visit.ctx(), id)
	if err != nil {
		return err
	}
	return visit.json(http.StatusOK, state)
}

func (visit *visit) apiCloudClusterEvidence() error {
	if err := visit.whole("include_inactive", "limit", "cursor"); err != nil {
		return err
	}
	limit, err := visit.pageSize()
	if err != nil {
		return err
	}
	cursor, err := visit.numberCursor()
	if err != nil {
		return err
	}
	includeInactive := visit.r.URL.Query().Get("include_inactive") == "true"
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	if _, err := visit.database.CloudCluster(visit.ctx(), id); err != nil {
		return err
	}
	items, err := visit.database.CloudEvidence(visit.ctx(), id, includeInactive)
	if err != nil {
		return err
	}
	rows := make([]cloudEvidenceJSON, 0)
	start := int(cursor)
	if start > len(items) {
		start = len(items)
	}
	end := min(start+limit, len(items))
	next := ""
	if end < len(items) {
		next = strconv.Itoa(end)
	}
	for _, item := range items[start:end] {
		rows = append(rows, cloudEvidenceJSON{
			ID: item.ID, CloudClusterID: item.CloudClusterID, Source: item.Source,
			ExternalID: item.ExternalID, Title: item.Title, Severity: item.Severity,
			State: item.State, NativeRuleID: item.NativeRuleID, Stale: item.Stale, ReadAt: item.ReadAt,
		})
	}
	return visit.json(http.StatusOK, list{Data: rows, Next: next})
}

// discoverAndSaveCloudClusters runs cloud discovery and saves discovered
// clusters plus its audit event in one transaction.
func (visit *visit) discoverAndSaveCloudClusters(account store.CloudAccount) ([]store.CloudCluster, error) {
	plane := visit.console.cloudControlPlanes[account.Provider]
	if plane == nil {
		return nil, refuse(http.StatusBadRequest, "No cloud discovery client is configured on this server for provider %s.", account.Provider)
	}
	regions := account.Regions
	if len(regions) == 0 && account.DefaultRegion != "" {
		regions = []string{account.DefaultRegion}
	}
	ctx, cancel := context.WithTimeout(visit.ctx(), 20*time.Second)
	defer cancel()
	spec := visit.console.cloudScanSpec(account, store.CloudCluster{Provider: account.Provider, Region: account.DefaultRegion})
	discovered, _, err := plane.Discover(ctx, spec, regions)
	if err != nil {
		return nil, refuse(http.StatusBadGateway, "Cloud discovery failed: %s", cloud.SanitizeError(err))
	}
	platform := "eks"
	if account.Provider != "aws" {
		platform = account.Provider
	}
	ids := make([]int64, 0, len(discovered))
	err = visit.change("cloud_account", strconv.FormatInt(account.ID, 10), store.Changes{"count": set(len(discovered))}, func(tx *store.Tx) error {
		for _, item := range discovered {
			nativeID := item.ARN
			if nativeID == "" {
				nativeID = item.Name
			}
			id, err := tx.SaveDiscoveredCloudCluster(store.CloudCluster{
				AccountID: account.ID, Provider: account.Provider, Platform: platform,
				NativeID: nativeID, Name: item.Name, Region: item.Region, KubernetesVersion: item.Version,
				EndpointURL: item.Endpoint, PrivateEndpoint: item.PrivateAccess, CreatedAtCloud: item.CreatedAt,
				CloudTags: item.Tags, Timezone: "UTC", Namespaces: []string{},
			})
			if err != nil {
				return err
			}
			ids = append(ids, id)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	items := make([]store.CloudCluster, 0, len(ids))
	for _, id := range ids {
		cc, err := visit.database.CloudCluster(visit.ctx(), id)
		if err != nil {
			return nil, err
		}
		items = append(items, cc)
	}
	return items, nil
}
