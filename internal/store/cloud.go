package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/sametsenturka/kubehunt/internal/domain"
)

// CloudAccount holds inbound read-only cloud credentials references and scope.
// Config holds non-secret settings and env:/file: references only.
type CloudAccount struct {
	ID              int64           `json:"id"`
	Name            string          `json:"name"`
	Provider        string          `json:"provider"`
	ManagedBy       string          `json:"managed_by"`
	Draft           bool            `json:"draft"`
	AuthMethod      string          `json:"auth_method"`
	ScopeID         string          `json:"scope_id"`
	ScopeName       string          `json:"scope_name,omitempty"`
	TenantID        string          `json:"tenant_id,omitempty"`
	DefaultRegion   string          `json:"default_region,omitempty"`
	Regions         []string        `json:"regions"`
	Config          json.RawMessage `json:"config"`
	SecretVersion   int             `json:"secret_version"`
	Enabled         bool            `json:"enabled"`
	Version         int             `json:"version"`
	LastTestStatus  string          `json:"last_test_status"`
	LastTestAt      time.Time       `json:"last_test_at,omitzero"`
	LastTestSummary string          `json:"last_test_summary,omitempty"`
	CreatedBy       string          `json:"created_by"`
	CreatedAt       time.Time       `json:"created_at"`
	UpdatedAt       time.Time       `json:"updated_at"`
}

const cloudAccountColumns = `id, name, provider, managed_by, draft, auth_method, scope_id, scope_name, tenant_id, default_region, regions, config_json, secret_version, enabled, version, last_test_status, COALESCE(last_test_at, 0), last_test_summary, created_by, created_at, updated_at`

func scanCloudAccount(rows *sql.Rows) (CloudAccount, error) {
	var item CloudAccount
	var regions, config string
	var lastTest int64
	err := rows.Scan(&item.ID, &item.Name, &item.Provider, &item.ManagedBy, &item.Draft, &item.AuthMethod, &item.ScopeID, &item.ScopeName, &item.TenantID, &item.DefaultRegion, &regions, &config, &item.SecretVersion, &item.Enabled, &item.Version, &item.LastTestStatus, &lastTest, &item.LastTestSummary, &item.CreatedBy, instant{&item.CreatedAt}, instant{&item.UpdatedAt})
	if err == nil {
		item.Regions = nil
		_ = json.Unmarshal([]byte(regions), &item.Regions)
		if item.Regions == nil {
			item.Regions = []string{}
		}
		item.Config = json.RawMessage(config)
		if lastTest > 0 {
			item.LastTestAt = time.UnixMilli(lastTest).UTC()
		}
	}
	return item, err
}

func (store *Store) CloudAccounts(ctx context.Context) ([]CloudAccount, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	return cloudAccounts(ctx, store, "")
}

func (store *Store) CloudAccount(ctx context.Context, id int64) (CloudAccount, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	return cloudAccountOne(ctx, store, id)
}

func cloudAccounts(ctx context.Context, store *Store, where string, args ...any) ([]CloudAccount, error) {
	items := []CloudAccount{}
	err := store.query(ctx, func(rows *sql.Rows) error {
		item, err := scanCloudAccount(rows)
		items = append(items, item)
		return err
	}, `SELECT `+cloudAccountColumns+` FROM cloud_accounts`+where+` ORDER BY name`, args...)
	return items, err
}

func cloudAccountOne(ctx context.Context, store *Store, id int64) (CloudAccount, error) {
	items, err := cloudAccounts(ctx, store, ` WHERE id = ?`, id)
	return only(items, err)
}

func (tx *Tx) CloudAccounts() ([]CloudAccount, error) {
	var items []CloudAccount
	err := tx.query(func(rows *sql.Rows) error {
		item, err := scanCloudAccount(rows)
		items = append(items, item)
		return err
	}, `SELECT `+cloudAccountColumns+` FROM cloud_accounts ORDER BY name`)
	return items, err
}

func (tx *Tx) CloudAccount(id int64) (CloudAccount, error) {
	var items []CloudAccount
	err := tx.query(func(rows *sql.Rows) error {
		item, err := scanCloudAccount(rows)
		items = append(items, item)
		return err
	}, `SELECT `+cloudAccountColumns+` FROM cloud_accounts WHERE id = ?`, id)
	return only(items, err)
}

func (tx *Tx) CloudAccountByName(name string) (CloudAccount, error) {
	var items []CloudAccount
	err := tx.query(func(rows *sql.Rows) error {
		item, err := scanCloudAccount(rows)
		items = append(items, item)
		return err
	}, `SELECT `+cloudAccountColumns+` FROM cloud_accounts WHERE name = ?`, name)
	return only(items, err)
}

func (tx *Tx) CreateCloudAccount(item CloudAccount) (int64, error) {
	return tx.insert(`INSERT INTO cloud_accounts (name, provider, managed_by, draft, auth_method, scope_id, scope_name, tenant_id, default_region, regions, config_json, enabled, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		item.Name, item.Provider, nonEmpty(item.ManagedBy, "db"), item.Draft, item.AuthMethod, item.ScopeID, item.ScopeName, item.TenantID, item.DefaultRegion, list(item.Regions), string(configJSON(item.Config)), item.Enabled, item.CreatedBy, millis(tx.Now), millis(tx.Now))
}

// UpdateCloudAccount updates mutable fields, checking optimistic version. It
// never touches encrypted secrets; secret_version bumps on credential writes.
func (tx *Tx) UpdateCloudAccount(item CloudAccount) error {
	changed, err := tx.changed(`UPDATE cloud_accounts SET name = ?, auth_method = ?, scope_id = ?, scope_name = ?, default_region = ?, regions = ?, config_json = ?, enabled = ?, updated_at = ?, version = version + 1 WHERE id = ? AND version = ? AND managed_by != 'yaml'`,
		item.Name, item.AuthMethod, item.ScopeID, item.ScopeName, item.DefaultRegion, list(item.Regions), string(configJSON(item.Config)), item.Enabled, millis(tx.Now), item.ID, item.Version)
	if err != nil {
		return err
	}
	if changed == 0 {
		// Distinguish optimistic conflict from YAML-managed or missing row.
		existing, getErr := tx.CloudAccount(item.ID)
		if getErr == nil && existing.ManagedBy == "yaml" {
			return ErrManagedByYAML
		}
		return ErrConflict
	}
	return nil
}

// UpsertYAMLCloudAccount syncs a cloud account declared in --config so UI and
// API list it as managed_by='yaml' (read-only in UI).
func (tx *Tx) UpsertYAMLCloudAccount(item CloudAccount) (int64, error) {
	existing, err := tx.CloudAccountByName(item.Name)
	if errors.Is(err, ErrNotFound) {
		item.ManagedBy = "yaml"
		if item.CreatedBy == "" {
			item.CreatedBy = "config"
		}
		return tx.CreateCloudAccount(item)
	}
	if err != nil {
		return 0, err
	}
	return existing.ID, tx.exec(`UPDATE cloud_accounts SET provider = ?, managed_by = 'yaml', auth_method = ?, scope_id = ?, scope_name = ?, default_region = ?, regions = ?, config_json = ?, enabled = ?, updated_at = ?, version = version + 1 WHERE id = ?`,
		item.Provider, item.AuthMethod, item.ScopeID, item.ScopeName, item.DefaultRegion, list(item.Regions), string(configJSON(item.Config)), item.Enabled, millis(tx.Now), existing.ID)
}

func (tx *Tx) SetCloudAccountTest(id int64, status, summary string) error {
	return tx.exec(`UPDATE cloud_accounts SET last_test_status = ?, last_test_at = ?, last_test_summary = ?, updated_at = ? WHERE id = ?`,
		status, millis(tx.Now), summary, millis(tx.Now), id)
}

func (tx *Tx) DeleteCloudAccount(id int64) error {
	count, err := tx.changed(`DELETE FROM cloud_accounts WHERE id = ? AND managed_by != 'yaml'`, id)
	if err != nil {
		return err
	}
	if count == 0 {
		if _, getErr := tx.CloudAccount(id); getErr == nil {
			return ErrManagedByYAML
		}
		return ErrNotFound
	}
	return nil
}

// ErrManagedByYAML marks an account that is read-only because it comes from --config.
var ErrManagedByYAML = errors.New("this cloud account is defined in the server's YAML configuration file")

func nonEmpty(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func configJSON(raw json.RawMessage) string {
	if len(raw) == 0 {
		return "{}"
	}
	return string(raw)
}

// CloudCluster is a discovered or enrolled cluster on a cloud provider.
type CloudCluster struct {
	ID                int64             `json:"id"`
	AccountID         int64             `json:"account_id"`
	Provider          string            `json:"provider"`
	Platform          string            `json:"platform"`
	NativeID          string            `json:"native_id"`
	Name              string            `json:"name"`
	Region            string            `json:"region"`
	LocationKind      string            `json:"location_kind,omitempty"`
	KubernetesVersion string            `json:"kubernetes_version"`
	EndpointURL       string            `json:"endpoint_url,omitempty"`
	PrivateEndpoint   bool              `json:"private_endpoint"`
	CreatedAtCloud    string            `json:"created_at_cloud,omitempty"`
	CloudTags         map[string]string `json:"cloud_tags,omitempty"`
	Labels            map[string]string `json:"labels,omitempty"`
	ClusterID         string            `json:"cluster_id,omitempty"`
	KubeSystemUID     string            `json:"kube_system_uid,omitempty"`
	Enrolled          bool              `json:"enrolled"`
	Enabled           bool              `json:"enabled"`
	TargetName        string            `json:"target_name,omitempty"`
	Schedule          string            `json:"schedule,omitempty"`
	Timezone          string            `json:"timezone"`
	Namespaces        []string          `json:"namespaces,omitempty"`
	ScanImages        bool              `json:"scan_images"`
	LastDiscoveredAt  time.Time         `json:"last_discovered_at,omitzero"`
	Version           int               `json:"version"`
	CreatedAt         time.Time         `json:"created_at"`
	UpdatedAt         time.Time         `json:"updated_at"`
}

const cloudClusterColumns = `id, account_id, provider, platform, native_id, name, region, location_kind, kubernetes_version, endpoint_url, private_endpoint, created_at_cloud, cloud_tags_json, labels_json, COALESCE(cluster_id, ''), kube_system_uid, enrolled, enabled, target_name, schedule, timezone, namespaces_json, scan_images, COALESCE(last_discovered_at, 0), version, created_at, updated_at`

func scanCloudCluster(rows *sql.Rows) (CloudCluster, error) {
	var item CloudCluster
	var tags, labels, namespaces string
	var discovered int64
	err := rows.Scan(&item.ID, &item.AccountID, &item.Provider, &item.Platform, &item.NativeID, &item.Name, &item.Region, &item.LocationKind, &item.KubernetesVersion, &item.EndpointURL, &item.PrivateEndpoint, &item.CreatedAtCloud, &tags, &labels, &item.ClusterID, &item.KubeSystemUID, &item.Enrolled, &item.Enabled, &item.TargetName, &item.Schedule, &item.Timezone, &namespaces, &item.ScanImages, &discovered, &item.Version, instant{&item.CreatedAt}, instant{&item.UpdatedAt})
	if err == nil {
		_ = json.Unmarshal([]byte(tags), &item.CloudTags)
		_ = json.Unmarshal([]byte(labels), &item.Labels)
		_ = json.Unmarshal([]byte(namespaces), &item.Namespaces)
		if discovered > 0 {
			item.LastDiscoveredAt = time.UnixMilli(discovered).UTC()
		}
	}
	return item, err
}

func (store *Store) CloudClusters(ctx context.Context) ([]CloudCluster, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var items []CloudCluster
	err := store.query(ctx, func(rows *sql.Rows) error {
		item, err := scanCloudCluster(rows)
		items = append(items, item)
		return err
	}, `SELECT `+cloudClusterColumns+` FROM cloud_clusters ORDER BY region, name`)
	return items, err
}

func (store *Store) CloudCluster(ctx context.Context, id int64) (CloudCluster, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var items []CloudCluster
	err := store.query(ctx, func(rows *sql.Rows) error {
		item, err := scanCloudCluster(rows)
		items = append(items, item)
		return err
	}, `SELECT `+cloudClusterColumns+` FROM cloud_clusters WHERE id = ?`, id)
	return only(items, err)
}

func (tx *Tx) CloudCluster(id int64) (CloudCluster, error) {
	var items []CloudCluster
	err := tx.query(func(rows *sql.Rows) error {
		item, err := scanCloudCluster(rows)
		items = append(items, item)
		return err
	}, `SELECT `+cloudClusterColumns+` FROM cloud_clusters WHERE id = ?`, id)
	return only(items, err)
}

func (tx *Tx) CloudClusterByNativeID(accountID int64, nativeID string) (CloudCluster, error) {
	var items []CloudCluster
	err := tx.query(func(rows *sql.Rows) error {
		item, err := scanCloudCluster(rows)
		items = append(items, item)
		return err
	}, `SELECT `+cloudClusterColumns+` FROM cloud_clusters WHERE account_id = ? AND native_id = ?`, accountID, nativeID)
	return only(items, err)
}

func (tx *Tx) CloudClusters() ([]CloudCluster, error) {
	var items []CloudCluster
	err := tx.query(func(rows *sql.Rows) error {
		item, err := scanCloudCluster(rows)
		items = append(items, item)
		return err
	}, `SELECT `+cloudClusterColumns+` FROM cloud_clusters ORDER BY region, name`)
	return items, err
}

// SaveDiscoveredCloudCluster upserts discovery metadata by (account_id, native_id)
// without overwriting enrollment or scheduling settings.
func (tx *Tx) SaveDiscoveredCloudCluster(item CloudCluster) (int64, error) {
	var existingID int64
	err := tx.one(`SELECT id FROM cloud_clusters WHERE account_id = ? AND native_id = ?`, []any{item.AccountID, item.NativeID}, &existingID)
	switch {
	case errors.Is(err, ErrNotFound):
		id, insErr := tx.insert(`INSERT INTO cloud_clusters (account_id, provider, platform, native_id, name, region, location_kind, kubernetes_version, endpoint_url, private_endpoint, created_at_cloud, cloud_tags_json, labels_json, enabled, timezone, namespaces_json, scan_images, last_discovered_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			item.AccountID, item.Provider, item.Platform, item.NativeID, item.Name, item.Region, item.LocationKind, item.KubernetesVersion, item.EndpointURL, item.PrivateEndpoint, item.CreatedAtCloud, encodeMap(item.CloudTags), encodeMap(item.Labels), true, nonEmpty(item.Timezone, "UTC"), list(item.Namespaces), item.ScanImages, millis(tx.Now), millis(tx.Now), millis(tx.Now))
		return id, insErr
	case err != nil:
		return 0, err
	default:
		err := tx.exec(`UPDATE cloud_clusters SET platform = ?, name = ?, region = ?, location_kind = ?, kubernetes_version = ?, endpoint_url = ?, private_endpoint = ?, created_at_cloud = ?, cloud_tags_json = ?, labels_json = ?, last_discovered_at = ?, updated_at = ?, version = version + 1 WHERE id = ?`,
			item.Platform, item.Name, item.Region, item.LocationKind, item.KubernetesVersion, item.EndpointURL, item.PrivateEndpoint, item.CreatedAtCloud, encodeMap(item.CloudTags), encodeMap(item.Labels), millis(tx.Now), millis(tx.Now), existingID)
		return existingID, err
	}
}

func encodeMap(values map[string]string) string {
	if len(values) == 0 {
		return "{}"
	}
	data, err := json.Marshal(values)
	if err != nil {
		return "{}"
	}
	return string(data)
}

func (tx *Tx) EnrollCloudCluster(item CloudCluster) error {
	return expect(tx.changed(`UPDATE cloud_clusters SET enrolled = ?, enabled = ?, target_name = ?, schedule = ?, timezone = ?, namespaces_json = ?, scan_images = ?, updated_at = ?, version = version + 1 WHERE id = ? AND version = ?`,
		item.Enrolled, item.Enabled, item.TargetName, item.Schedule, item.Timezone, list(item.Namespaces), item.ScanImages, millis(tx.Now), item.ID, item.Version))
}

func (tx *Tx) LinkCloudClusterToCluster(cloudClusterID int64, clusterID, kubeSystemUID string) error {
	return tx.exec(`UPDATE cloud_clusters SET cluster_id = ?, kube_system_uid = COALESCE(NULLIF(?, ''), kube_system_uid), updated_at = ? WHERE id = ?`, clusterID, kubeSystemUID, millis(tx.Now), cloudClusterID)
}

// SaveCloudScanContext persists the immutable cloud snapshot of one scan, linked
// through the cloud cluster whose target_name produced the scan row.
func (tx *Tx) SaveCloudScanContext(scanID int64, cloud *domain.CloudState) error {
	if cloud == nil {
		return nil
	}
	summary, _ := json.Marshal(map[string]any{"gaps": len(cloud.Gaps), "platform": cloud.Platform})
	coverage := "evaluated"
	if len(cloud.Gaps) > 0 {
		coverage = "partial"
	}
	return tx.exec(`INSERT INTO cloud_scan_contexts (scan_id, cloud_cluster_id, context_json, source, coverage, summary, created_at)
SELECT ?, c.id, ?, 'live', ?, ?, ? FROM cloud_clusters c JOIN scans s ON c.target_name = s.target WHERE s.id = ? ON CONFLICT DO NOTHING`,
		scanID, []byte(encode(cloud)), coverage, string(summary), millis(tx.Now), scanID)
}

func (store *Store) CloudScanContext(ctx context.Context, scanID int64) (domain.CloudState, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var data []byte
	err := store.one(ctx, `SELECT context_json FROM cloud_scan_contexts WHERE scan_id = ?`, []any{scanID}, &data)
	if err != nil {
		return domain.CloudState{}, notFound(err)
	}
	var state domain.CloudState
	if err := json.Unmarshal(data, &state); err != nil {
		return domain.CloudState{}, err
	}
	return state, nil
}

func (store *Store) LatestCloudScanContext(ctx context.Context, cloudClusterID int64) (domain.CloudState, int64, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var data []byte
	var scanID int64
	err := store.one(ctx, `SELECT scan_id, context_json FROM cloud_scan_contexts WHERE cloud_cluster_id = ? ORDER BY scan_id DESC LIMIT 1`, []any{cloudClusterID}, &scanID, &data)
	if err != nil {
		return domain.CloudState{}, 0, notFound(err)
	}
	var state domain.CloudState
	if err := json.Unmarshal(data, &state); err != nil {
		return domain.CloudState{}, 0, err
	}
	return state, scanID, nil
}

// SetCloudClusterTargetName assigns a stable scan target label before a scan starts.
func (tx *Tx) SetCloudClusterTargetName(id int64, targetName string) error {
	return tx.exec(`UPDATE cloud_clusters SET target_name = ?, updated_at = ? WHERE id = ?`, targetName, millis(tx.Now), id)
}

// LinkCloudClusterByScan links the cloud cluster that produced scanID to the
// historical clusters.id row so findings and cluster history join cleanly.
func (tx *Tx) LinkCloudClusterByScan(scanID int64, clusterID, kubeSystemUID string) error {
	return tx.exec(`UPDATE cloud_clusters SET cluster_id = ?, kube_system_uid = COALESCE(NULLIF(?, ''), kube_system_uid), updated_at = ? WHERE id = (SELECT cloud_cluster_id FROM cloud_scan_contexts WHERE scan_id = ?)`,
		clusterID, kubeSystemUID, millis(tx.Now), scanID)
}

// CloudJob tracks an async discovery or preflight operation.
type CloudJob struct {
	ID        int64     `json:"id"`
	Kind      string    `json:"kind"`
	AccountID int64     `json:"account_id,omitempty"`
	Status    string    `json:"status"`
	Progress  string    `json:"progress"`
	Message   string    `json:"message,omitempty"`
	Actor     string    `json:"actor"`
	StartedAt time.Time `json:"started_at,omitzero"`
	EndedAt   time.Time `json:"ended_at,omitzero"`
	CreatedAt time.Time `json:"created_at"`
}

const cloudJobColumns = `id, kind, COALESCE(account_id, 0), status, progress_json, message, actor, COALESCE(started_at, 0), COALESCE(ended_at, 0), created_at`

func scanCloudJob(rows *sql.Rows) (CloudJob, error) {
	var item CloudJob
	var started, ended int64
	err := rows.Scan(&item.ID, &item.Kind, &item.AccountID, &item.Status, &item.Progress, &item.Message, &item.Actor, &started, &ended, instant{&item.CreatedAt})
	if err == nil {
		if started > 0 {
			item.StartedAt = time.UnixMilli(started).UTC()
		}
		if ended > 0 {
			item.EndedAt = time.UnixMilli(ended).UTC()
		}
	}
	return item, err
}

func (tx *Tx) CreateCloudJob(item CloudJob) (int64, error) {
	return tx.insert(`INSERT INTO cloud_jobs (kind, account_id, status, progress_json, message, actor, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		item.Kind, item.AccountID, nonEmpty(item.Status, "queued"), nonEmpty(item.Progress, "{}"), item.Message, item.Actor, millis(tx.Now))
}

func (tx *Tx) SetCloudJobStatus(id int64, status, progress, message string) error {
	started, ended := "", ""
	now := millis(tx.Now)
	switch status {
	case "running":
		started = `, started_at = ` + itoaInt64(now)
	case "succeeded", "failed":
		ended = `, ended_at = ` + itoaInt64(now)
	}
	progressVal := progress
	if progressVal == "" {
		progressVal = "{}"
	}
	return tx.exec(`UPDATE cloud_jobs SET status = ?, progress_json = ?, message = ?`+started+ended+` WHERE id = ?`, status, progressVal, message, id)
}

func itoaInt64(value int64) string {
	data, _ := json.Marshal(value)
	return string(data)
}

func (store *Store) CloudJob(ctx context.Context, id int64) (CloudJob, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var items []CloudJob
	err := store.query(ctx, func(rows *sql.Rows) error {
		item, err := scanCloudJob(rows)
		items = append(items, item)
		return err
	}, `SELECT `+cloudJobColumns+` FROM cloud_jobs WHERE id = ?`, id)
	return only(items, err)
}

func (store *Store) RunningCloudJob(ctx context.Context, accountID int64, kind string) (CloudJob, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var items []CloudJob
	err := store.query(ctx, func(rows *sql.Rows) error {
		item, err := scanCloudJob(rows)
		items = append(items, item)
		return err
	}, `SELECT `+cloudJobColumns+` FROM cloud_jobs WHERE account_id = ? AND kind = ? AND status IN ('queued', 'running') ORDER BY id DESC LIMIT 1`, accountID, kind)
	if err != nil || len(items) == 0 {
		return CloudJob{}, false, err
	}
	return items[0], true, nil
}

func (tx *Tx) RunningCloudJob(accountID int64, kind string) (bool, error) {
	var count int
	err := tx.one(`SELECT COUNT(*) FROM cloud_jobs WHERE account_id = ? AND kind = ? AND status IN ('queued', 'running')`, []any{accountID, kind}, &count)
	return count > 0, err
}

// InterruptCloudJobs marks jobs left queued/running by a crashed process as failed.
func (store *Store) InterruptCloudJobs(ctx context.Context) error {
	return store.Write(ctx, func(tx *Tx) error {
		return tx.exec(`UPDATE cloud_jobs SET status = 'failed', message = 'KubeHunt stopped before the job ended.', ended_at = ? WHERE status IN ('queued', 'running')`, millis(tx.Now))
	})
}

// CloudEvidence is one external finding imported from a native or third-party scanner.
type CloudEvidence struct {
	ID             string    `json:"id"`
	CloudClusterID int64     `json:"cloud_cluster_id"`
	ScanID         int64     `json:"scan_id,omitempty"`
	Source         string    `json:"source"`
	ExternalID     string    `json:"external_id"`
	Title          string    `json:"title"`
	Severity       string    `json:"severity"`
	State          string    `json:"state"`
	Category       string    `json:"category,omitempty"`
	ResourceID     string    `json:"resource_native_id,omitempty"`
	Kind           string    `json:"kind,omitempty"`
	Namespace      string    `json:"namespace,omitempty"`
	NativeRuleID   string    `json:"native_rule_id,omitempty"`
	ObservedAt     time.Time `json:"observed_at,omitzero"`
	ReadAt         time.Time `json:"read_at"`
	Stale          bool      `json:"stale"`
}

func (store *Store) CloudEvidence(ctx context.Context, cloudClusterID int64, includeInactive bool) ([]CloudEvidence, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	items := []CloudEvidence{}
	stateFilter := ` AND state != 'resolved'`
	if includeInactive {
		stateFilter = ""
	}
	err := store.query(ctx, func(rows *sql.Rows) error {
		var item CloudEvidence
		var observed int64
		if err := rows.Scan(&item.ID, &item.CloudClusterID, &item.ScanID, &item.Source, &item.ExternalID, &item.Title, &item.Severity, &item.State, &item.Category, &item.ResourceID, &item.Kind, &item.Namespace, &item.NativeRuleID, &observed, instant{&item.ReadAt}, &item.Stale); err != nil {
			return err
		}
		if observed > 0 {
			item.ObservedAt = time.UnixMilli(observed).UTC()
		}
		items = append(items, item)
		return nil
	}, `SELECT id, cloud_cluster_id, COALESCE(scan_id, 0), source, external_id, title, severity, state, category, resource_native_id, kind, namespace, native_rule_id, COALESCE(observed_at, 0), read_at, stale FROM cloud_evidence WHERE cloud_cluster_id = ?`+stateFilter+` ORDER BY read_at DESC, id`, cloudClusterID)
	return items, err
}
