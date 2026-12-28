-- Cloud accounts hold inbound read-only credentials and scope for AWS, GCP, and Azure.
-- Secret values are NEVER stored in config JSON; config_json holds non-secret settings
-- and env:/file: references. Uploaded secrets live only in cloud_secrets (encrypted).

CREATE TABLE cloud_accounts (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  name          TEXT NOT NULL UNIQUE,
  provider      TEXT NOT NULL CHECK (provider IN ('aws', 'gcp', 'azure')),
  managed_by    TEXT NOT NULL DEFAULT 'db' CHECK (managed_by IN ('db', 'yaml')),
  draft         INTEGER NOT NULL DEFAULT 0 CHECK (draft IN (0, 1)),
  auth_method   TEXT NOT NULL,
  scope_id      TEXT NOT NULL DEFAULT '',
  scope_name    TEXT NOT NULL DEFAULT '',
  tenant_id     TEXT NOT NULL DEFAULT '',
  default_region TEXT NOT NULL DEFAULT '',
  regions       TEXT NOT NULL DEFAULT '[]',
  config_json   TEXT NOT NULL DEFAULT '{}',
  secret_version INTEGER NOT NULL DEFAULT 0,
  enabled       INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  version       INTEGER NOT NULL DEFAULT 1,
  last_test_status TEXT NOT NULL DEFAULT 'never' CHECK (last_test_status IN ('never', 'ok', 'partial', 'failed')),
  last_test_at  INTEGER,
  last_test_summary TEXT NOT NULL DEFAULT '',
  created_by    TEXT NOT NULL,
  created_at    INTEGER NOT NULL,
  updated_at    INTEGER NOT NULL
);

CREATE TABLE cloud_secrets (
  account_id    INTEGER NOT NULL REFERENCES cloud_accounts(id) ON DELETE CASCADE,
  field_name    TEXT NOT NULL,
  key_version   INTEGER NOT NULL DEFAULT 1,
  wrap_mode     TEXT NOT NULL CHECK (wrap_mode IN ('kms', 'local')),
  wrapped_dek   BLOB NOT NULL,
  nonce         BLOB NOT NULL,
  ciphertext    BLOB NOT NULL,
  created_at    INTEGER NOT NULL,
  updated_at    INTEGER NOT NULL,
  PRIMARY KEY (account_id, field_name)
) WITHOUT ROWID;

CREATE TABLE cloud_clusters (
  id               INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id       INTEGER NOT NULL REFERENCES cloud_accounts(id) ON DELETE CASCADE,
  provider         TEXT NOT NULL CHECK (provider IN ('aws', 'gcp', 'azure')),
  platform         TEXT NOT NULL,
  native_id        TEXT NOT NULL,
  name             TEXT NOT NULL,
  region           TEXT NOT NULL DEFAULT '',
  location_kind    TEXT NOT NULL DEFAULT '',
  resource_group   TEXT NOT NULL DEFAULT '',
  kubernetes_version TEXT NOT NULL DEFAULT '',
  endpoint_url     TEXT NOT NULL DEFAULT '',
  private_endpoint INTEGER NOT NULL DEFAULT 0 CHECK (private_endpoint IN (0, 1)),
  created_at_cloud TEXT NOT NULL DEFAULT '',
  cloud_tags_json  TEXT NOT NULL DEFAULT '{}',
  labels_json      TEXT NOT NULL DEFAULT '{}',
  cluster_id       TEXT REFERENCES clusters(id) ON UPDATE CASCADE ON DELETE SET NULL,
  kube_system_uid  TEXT NOT NULL DEFAULT '',
  enrolled         INTEGER NOT NULL DEFAULT 0 CHECK (enrolled IN (0, 1)),
  enabled          INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  target_name      TEXT NOT NULL DEFAULT '',
  schedule         TEXT NOT NULL DEFAULT '',
  timezone         TEXT NOT NULL DEFAULT 'UTC',
  namespaces_json  TEXT NOT NULL DEFAULT '[]',
  scan_images      INTEGER NOT NULL DEFAULT 0 CHECK (scan_images IN (0, 1)),
  last_discovered_at INTEGER,
  version          INTEGER NOT NULL DEFAULT 1,
  created_at       INTEGER NOT NULL,
  updated_at       INTEGER NOT NULL,
  UNIQUE (account_id, native_id)
);
CREATE INDEX idx_cloud_accounts_active ON cloud_accounts(draft, enabled);
CREATE INDEX idx_cloud_clusters_cluster_id ON cloud_clusters(cluster_id) WHERE cluster_id IS NOT NULL;
CREATE INDEX idx_cloud_clusters_enrolled ON cloud_clusters(enrolled) WHERE enrolled = 1;
CREATE UNIQUE INDEX idx_cloud_clusters_target_name ON cloud_clusters(target_name) WHERE target_name != '';

CREATE TABLE cloud_scan_contexts (
  scan_id          INTEGER PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
  cloud_cluster_id INTEGER NOT NULL REFERENCES cloud_clusters(id) ON DELETE CASCADE,
  context_json     BLOB NOT NULL,
  source           TEXT NOT NULL DEFAULT 'live' CHECK (source IN ('live', 'relay', 'import')),
  coverage         TEXT NOT NULL DEFAULT 'evaluated' CHECK (coverage IN ('evaluated', 'partial', 'not_assessed')),
  summary          TEXT NOT NULL DEFAULT '{}',
  created_at       INTEGER NOT NULL
);
CREATE INDEX idx_cloud_scan_contexts_cluster ON cloud_scan_contexts(cloud_cluster_id, scan_id DESC);

CREATE TABLE cloud_evidence (
  id               TEXT PRIMARY KEY,
  cloud_cluster_id INTEGER NOT NULL REFERENCES cloud_clusters(id) ON DELETE CASCADE,
  scan_id          INTEGER REFERENCES scans(id) ON DELETE SET NULL,
  source           TEXT NOT NULL,
  external_id      TEXT NOT NULL,
  title            TEXT NOT NULL,
  severity         TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info', 'unknown')),
  state            TEXT NOT NULL,
  category         TEXT NOT NULL DEFAULT '',
  resource_native_id TEXT NOT NULL DEFAULT '',
  kind             TEXT NOT NULL DEFAULT '',
  namespace        TEXT NOT NULL DEFAULT '',
  native_rule_id   TEXT NOT NULL DEFAULT '',
  observed_at      INTEGER,
  read_at          INTEGER NOT NULL,
  stale            INTEGER NOT NULL DEFAULT 0 CHECK (stale IN (0, 1)),
  payload          BLOB NOT NULL DEFAULT '{}',
  UNIQUE (cloud_cluster_id, source, external_id)
);
CREATE INDEX idx_cloud_evidence_lookup ON cloud_evidence(cloud_cluster_id, state, severity);

CREATE TABLE cloud_jobs (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  kind          TEXT NOT NULL CHECK (kind IN ('discovery', 'preflight')),
  account_id    INTEGER REFERENCES cloud_accounts(id) ON DELETE CASCADE,
  status        TEXT NOT NULL CHECK (status IN ('queued', 'running', 'succeeded', 'failed')),
  progress_json TEXT NOT NULL DEFAULT '{}',
  message       TEXT NOT NULL DEFAULT '',
  actor         TEXT NOT NULL,
  started_at    INTEGER,
  ended_at      INTEGER,
  created_at    INTEGER NOT NULL
);
CREATE INDEX idx_cloud_jobs_account ON cloud_jobs(account_id, id DESC);

ALTER TABLE clusters ADD COLUMN kube_system_uid TEXT NOT NULL DEFAULT '';
CREATE INDEX idx_clusters_kube_system_uid ON clusters(kube_system_uid) WHERE kube_system_uid != '';

ALTER TABLE findings ADD COLUMN provider TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN cloud_account TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN region TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN cloud_platform TEXT NOT NULL DEFAULT '';
CREATE INDEX idx_findings_provider ON findings(provider) WHERE provider != '';
CREATE INDEX idx_findings_cloud_account ON findings(cloud_account) WHERE cloud_account != '';
CREATE INDEX idx_findings_region ON findings(region) WHERE region != '';
CREATE INDEX idx_findings_cloud_platform ON findings(cloud_platform) WHERE cloud_platform != '';
