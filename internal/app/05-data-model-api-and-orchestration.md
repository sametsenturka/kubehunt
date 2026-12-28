# 05 — Data Model, REST API, Configuration, and Scan Orchestration Standard

**Normative scope:** SQLite schema migration `0014`, table & column conventions, REST API v1 routes and pagination/error semantics, CLI flags and `--config` YAML schema, UI enrollment persistence across restarts, preflight and scan job execution, cloud API rate limits, partial-failure handling, and cloud audit-log ingestion into KubeHunt's existing detector.

**Verified codebase facts (`origin/main` `b010c15`):**
- Migrations live in `internal/store/migrations/` as embedded numbered SQL (`0001` through `0013_images.sql` — highest on baseline is `0013`). Tables use `TEXT`/`INTEGER` timestamps in **milliseconds** via `millis(t)` / `instant{...}` helpers (`store/sql.go`), and optimistic locking via `version` column (`UPDATE ... SET version = version + 1 WHERE id = ? AND version = ?` returning `store.ErrConflict` on 0 rows changed).
- `scans.status` has a SQL `CHECK (status IN ('running', 'succeeded', 'failed', 'interrupted'))` — **cannot add new status strings without rebuilding the SQLite table.** Never alter that check constraint.
- `scans` has `modules` (JSON array of module names), `scope` (JSON namespace scope), `gaps` (count), `score` (nullable), and `cluster_id` (nullable until a scan reaches the cluster). `0006` added `kubernetes` column; `0008` added `assets`/`unowned`.
- `clusters` columns: `id` (PK TEXT), `name`, `context`, `server`, `first_seen`, `last_seen`, `observed` (JSON per-kind namespaces read — prevents marking objects new/resolved when earlier scans couldn't see them).
- `store.Actor{Type, ID, Name, Address, RequestID}` with `store.System` (`Type: "system", ID: "kubehunt", Name: "KubeHunt"`). `tx.Audit(store.Event)` and `store.Changes` field diffs record audit history inside the same `database.Write(ctx, func(tx *store.Tx) error)` transaction.
- API routes: `route{method, pattern, permission auth.Permission, action string, handle func(*visit) error}` slices aggregated by `console.routeTable()` (`api.go` `apiRoutes` + `complianceRoutes`, `connectionRoutes`, etc.). API pattern strings are relative to `apiPrefix = "/api/v1/"`, registered as `mux.HandleFunc(item.method+" "+item.pattern, ...)` (Go 1.22 `ServeMux` `{id}` wildcards).
- API list envelope: `list{Data any json:"data", Next string json:"next_cursor,omitempty"}`; helpers `visit.pageSize()` (`limit` default **100**, min 1, max **1000**, else HTTP 400), `visit.numberCursor()` (`cursor` positive int64, else `store.ErrCursor` / HTTP 400), and `visit.known("param1", "param2")` rejecting any unknown query parameter with HTTP 400 (`cluster` is always implicitly allowed by `known`).
- `api.go` header contract: *"apiRoutes is version 1 of the API. It only ever gains fields and addresses. The file openapi.json describes it, and a test compares both."* -> **`internal/web/openapi.json` must be updated in the same commit as route changes.**
- API idempotency middleware already supports `Idempotency-Key` header (<=255 chars, cached per `KeyID` in `idempotency_keys` table; body and method+URI hash verified).
- Custom routes: `POST` browser forms require CSRF `{{template "token" .Frame}}` and `action` audit string on `route` (e.g. `"dashboard.create"` — dotted lowercase convention; use `cloud_account.create` etc. — match exact style of existing strings like `dashboard.create`, `scan.start` — note `dashboard.create` uses a **dot** while some use `target.policy` — all use dots, e.g. `cloud_account.create`? Look at existing examples: `scan.start`, `dashboard.create`, `framework.create`, `rule.import`, `target.policy` — the first part is singular noun: use **`cloudAccount.create`? No — stick to lowercase letters/dots matching existing single-word prefixes: use `cloud.create_account`? Existing convention is `<resource>.<verb>` with single-word resource (`dashboard.create`, `framework.create`, `rule.create`). To match cleanly use singular noun `cloud_account.create` (all lowercase, no underscores in resource prefix) and `cloud_cluster.enroll`, `cloudscan.start` (or reuse `scan.start` for scans as mandated in `03`). Document exact strings in table below so every implementer uses the same strings.

---

## 1. Database migration `0014_cloud_environments.sql`

Create `internal/store/migrations/0014_cloud_environments.sql` (verify store's migration loader embeds all `.sql` in directory sorted lexicographically — follow existing zero-padding 4-digit names `0014_...`).

```sql
-- Cloud accounts hold inbound read-only credentials and scope for AWS, GCP, and Azure.
-- Secret values are NEVER stored in config JSON; config_json holds non-secret settings
-- and env:/file: references. Uploaded secrets live only in cloud_secrets (encrypted).

CREATE TABLE cloud_accounts (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  name          TEXT NOT NULL UNIQUE,
  provider      TEXT NOT NULL CHECK (provider IN ('aws', 'gcp', 'azure')),
  managed_by    TEXT NOT NULL DEFAULT 'db' CHECK (managed_by IN ('db', 'yaml')), -- 'yaml' accounts are read-only in UI
  auth_method   TEXT NOT NULL, -- 'role-assume' | 'default-chain' | 'wif' | 'sa-key' | 'managed-identity' | 'workload-identity' | 'service-principal' | 'profile'
  scope_id      TEXT NOT NULL DEFAULT '',   -- expected AWS account ID / GCP project ID / Azure subscription ID (verified on preflight)
  scope_name    TEXT NOT NULL DEFAULT '',   -- account alias / project display name / subscription name (informational)
  tenant_id     TEXT NOT NULL DEFAULT '',   -- Azure Entra tenant (or GCP org ID optional context)
  default_region TEXT NOT NULL DEFAULT '',
  regions       TEXT NOT NULL DEFAULT '[]', -- JSON string array of regions / locations / region filter for discovery
  config_json   TEXT NOT NULL DEFAULT '{}', -- non-secret settings only (roleArn, externalId ref, impersonate SA email, clientId, etc.)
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

-- Envelope-encrypted secret material uploaded via UI/API. Only readable by server crypto helper.
CREATE TABLE cloud_secrets (
  account_id    INTEGER NOT NULL REFERENCES cloud_accounts(id) ON DELETE CASCADE,
  field_name    TEXT NOT NULL, -- 'aws.externalId' | 'aws.secretAccessKey' | 'gcp.serviceAccountKey' | 'azure.clientSecret' | ...
  key_version   INTEGER NOT NULL DEFAULT 1,
  wrap_mode     TEXT NOT NULL CHECK (wrap_mode IN ('kms', 'local')),
  wrapped_dek   BLOB NOT NULL,
  nonce         BLOB NOT NULL, -- 12 bytes AES-GCM nonce
  ciphertext    BLOB NOT NULL, -- AES-GCM sealed ciphertext + tag; AAD = "<account_id>|<field_name>"
  created_at    INTEGER NOT NULL,
  updated_at    INTEGER NOT NULL,
  PRIMARY KEY (account_id, field_name)
) WITHOUT ROWID;

-- Clusters discovered on a cloud account or explicitly enrolled via cloud credentials.
CREATE TABLE cloud_clusters (
  id               INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id       INTEGER NOT NULL REFERENCES cloud_accounts(id) ON DELETE CASCADE,
  provider         TEXT NOT NULL CHECK (provider IN ('aws', 'gcp', 'azure')),
  platform         TEXT NOT NULL, -- 'eks' | 'gke' | 'gke-autopilot' | 'aks' | 'aks-automatic' | 'ec2-k8s' | ...
  native_id        TEXT NOT NULL, -- EKS ARN, GKE canonical projects/.../locations/.../clusters/... path, or lowercased ARM ID
  name             TEXT NOT NULL, -- human display name
  region           TEXT NOT NULL DEFAULT '',
  location_kind    TEXT NOT NULL DEFAULT '', -- 'region' | 'zone'
  resource_group   TEXT NOT NULL DEFAULT '', -- Azure resource group or GCP parent folder context
  kubernetes_version TEXT NOT NULL DEFAULT '',
  endpoint_url     TEXT NOT NULL DEFAULT '', -- reported by cloud API; never used without validateClusterTransport + endpoint binding
  private_endpoint INTEGER NOT NULL DEFAULT 0 CHECK (private_endpoint IN (0, 1)),
  created_at_cloud TEXT NOT NULL DEFAULT '', -- cloud-reported creation time string (recreate discriminator)
  cloud_tags_json  TEXT NOT NULL DEFAULT '{}',
  labels_json      TEXT NOT NULL DEFAULT '{}',
  -- Link to the scanned cluster history identity once a scan has reached it:
  cluster_id       TEXT REFERENCES clusters(id) ON UPDATE CASCADE ON DELETE SET NULL,
  kube_system_uid  TEXT NOT NULL DEFAULT '',
  -- Enrollment = managed as a standing clusterTarget on this KubeHunt server:
  enrolled         INTEGER NOT NULL DEFAULT 0 CHECK (enrolled IN (0, 1)),
  enabled          INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  target_name      TEXT NOT NULL DEFAULT '', -- stable key in console.targets and scans.target when enrolled
  schedule         TEXT NOT NULL DEFAULT '', -- cron or interval (e.g. "0 2 * * *" or "6h"); empty = inherit server schedule / manual only
  timezone         TEXT NOT NULL DEFAULT 'UTC',
  namespaces_json  TEXT NOT NULL DEFAULT '[]',
  scan_images      INTEGER NOT NULL DEFAULT 0 CHECK (scan_images IN (0, 1)),
  last_discovered_at INTEGER,
  version          INTEGER NOT NULL DEFAULT 1,
  created_at       INTEGER NOT NULL,
  updated_at       INTEGER NOT NULL,
  UNIQUE (account_id, native_id)
);
CREATE INDEX idx_cloud_clusters_cluster_id ON cloud_clusters(cluster_id) WHERE cluster_id IS NOT NULL;
CREATE INDEX idx_cloud_clusters_enrolled ON cloud_clusters(enrolled) WHERE enrolled = 1;

-- Immutable normalized CloudState JSON per scan, so historical findings and compliance reports
-- can be explained and re-rendered against the exact cloud facts seen at that time.
CREATE TABLE cloud_scan_contexts (
  scan_id          INTEGER PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
  cloud_cluster_id INTEGER NOT NULL REFERENCES cloud_clusters(id) ON DELETE CASCADE,
  context_json     BLOB NOT NULL,   -- domain.CloudState JSON (canonical field order via encoding/json on structs)
  source           TEXT NOT NULL DEFAULT 'live' CHECK (source IN ('live', 'relay', 'import')),
  coverage         TEXT NOT NULL DEFAULT 'evaluated' CHECK (coverage IN ('evaluated', 'partial', 'not_assessed')),
  summary          TEXT NOT NULL DEFAULT '{}', -- small denormalized JSON counts for fast fleet list queries (counts by cloudCategory)
  created_at       INTEGER NOT NULL
);
CREATE INDEX idx_cloud_scan_contexts_cluster ON cloud_scan_contexts(cloud_cluster_id, scan_id DESC);

-- External findings produced by cloud-native or third-party scanners (Security Hub, SCC, Defender, kube-bench, Insights).
-- NEVER mixed into `findings` so severity KPIs and rule ownership are never double-counted.
CREATE TABLE cloud_evidence (
  id               TEXT PRIMARY KEY, -- first 24 hex chars of sha256(cloud_cluster_id || source || external_id)
  cloud_cluster_id INTEGER NOT NULL REFERENCES cloud_clusters(id) ON DELETE CASCADE,
  scan_id          INTEGER REFERENCES scans(id) ON DELETE SET NULL,
  source           TEXT NOT NULL,    -- 'aws-security-hub' | 'aws-guardduty' | 'aws-eks-insights' | 'gcp-scc' | 'azure-defender' | 'kube-bench-import'
  external_id      TEXT NOT NULL,
  title            TEXT NOT NULL,
  severity         TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info', 'unknown')),
  state            TEXT NOT NULL,    -- source state verbatim-ish normalized: 'active', 'archived', 'resolved', 'suppressed', 'unknown'
  category         TEXT NOT NULL DEFAULT '',
  resource_native_id TEXT NOT NULL DEFAULT '',
  kind             TEXT NOT NULL DEFAULT '',
  namespace        TEXT NOT NULL DEFAULT '',
  native_rule_id   TEXT NOT NULL DEFAULT '', -- mapped KubeHunt rule ID if equivalent (corroboration link, not merge)
  observed_at      INTEGER,                -- provider's last-observed / updated time (nullable if unknown)
  read_at          INTEGER NOT NULL,       -- when KubeHunt fetched/imported it
  stale            INTEGER NOT NULL DEFAULT 0 CHECK (stale IN (0, 1)),
  payload          BLOB NOT NULL DEFAULT '{}', -- sanitized external JSON fields (no creds)
  UNIQUE (cloud_cluster_id, source, external_id)
);
CREATE INDEX idx_cloud_evidence_lookup ON cloud_evidence(cloud_cluster_id, state, severity);

-- Async cloud operations (discovery, preflight tests) that must survive polling and restart cleanly.
CREATE TABLE cloud_jobs (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  kind          TEXT NOT NULL CHECK (kind IN ('discovery', 'preflight')),
  account_id    INTEGER REFERENCES cloud_accounts(id) ON DELETE CASCADE,
  status        TEXT NOT NULL CHECK (status IN ('queued', 'running', 'succeeded', 'failed')),
  progress_json TEXT NOT NULL DEFAULT '{}', -- completed steps, checks passed/failed/pending (never credentials)
  message       TEXT NOT NULL DEFAULT '',   -- redacted error/summary message
  actor         TEXT NOT NULL,
  started_at    INTEGER,
  ended_at      INTEGER,
  created_at    INTEGER NOT NULL
);
CREATE INDEX idx_cloud_jobs_account ON cloud_jobs(account_id, id DESC);
```

### 1.1 Additive column changes on existing tables (safe SQLite `ADD COLUMN`)

```sql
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
```

Why columns instead of JSON `Payload` search: `internal/query/field.go` `Column` expressions compile to parameterized SQL columns (`"Text from a person never enters the SQL"`). Adding `provider`, `cloud_account` (holds AWS account ID / GCP project ID / Azure subscription ID), `region`, and `cloud_platform` as indexed `TEXT` columns lets query fields `provider:aws`, `account:864336760739`, `region:eu-north-1`, `cloud_platform:eks` filter in SQL directly via `store.FindingQuery` conditions instead of slow post-filtering in Go. Populate them in `history/observe.go` from `result.State.Cloud` when non-nil (`provider` = `Cloud.Provider`, `cloud_account` = `Cloud.ScopeID`, `region` = `Cloud.Region`, `cloud_platform` = `Cloud.Platform`, `""` for non-cloud scans).

### 1.2 Store layer conventions (`internal/store/cloud.go`, `cloud_secrets.go`, `cloud_evidence.go`)

- Methods take `ctx context.Context` with `queryTimeout` (see `store/targets.go` `context.WithTimeout(ctx, queryTimeout)`), write inside `store.Write(ctx, fn)` transactions.
- `UpdateCloudAccount(item CloudAccount)` checks `version` like `UpdateConnection` -> `ErrConflict` -> HTTP **409** (`problem` JSON with clear message `"This cloud account changed since you loaded it. Reload and try again."`).
- Optimistic version on `cloud_clusters` updates too (`schedule`, `enabled`, `namespaces_json`).
- **`store.Retention` integration:** `internal/store/retention.go` governs scan/history pruning. When old `scans` rows are pruned, `cloud_scan_contexts` cascades via `ON DELETE CASCADE`; `cloud_evidence` with `ON DELETE SET NULL` on `scan_id` keeps external evidence rows until superseded by next import (or retention window `observed_at` older than 90 days and `state` resolved — specify cleanup in retention pass). Deleting a `CloudAccount` cascades `cloud_clusters` (`ON DELETE CASCADE` on `account_id`) — **careful:** that would also cascade `cloud_scan_contexts` and delete external evidence, and set `cluster_id` FK on `cloud_clusters`? Deleting `cloud_clusters` rows does NOT delete `clusters`/`findings`/`scans` (those FKs are `ON DELETE SET NULL` or independent), so historical KubeHunt findings stay intact while credential records and raw cloud JSON for deleted account are removed. Also zeroize and explicitly `DELETE FROM cloud_secrets` (cascades via FK — ensure SQLite foreign keys are ON in store connection — KubeHunt uses FKs so `PRAGMA foreign_keys = ON` must be verified present in `internal/store/sql.go`). Test account deletion behavior explicitly in `store` tests.

---

## 2. REST API v1 standard (`internal/web/api_cloud.go`)

Add `var cloudRoutes = []route{...}` and append `cloudRoutes...` in `console.routeTable()` alongside existing `connectionRoutes` etc. All routes use `/api/v1/` prefix via `routeTable()`'s `apiPrefix` logic (`item.pattern = apiPrefix + item.pattern` — keep pattern strings unprefixed like `"cloud-accounts"` in `cloudRoutes`, matching existing slices).

### 2.1 Routes and permissions

| Method | Pattern (relative to `/api/v1/`) | Permission | `action` (audit on writes) | Success status & body |
| --- | --- | --- | --- | --- |
| `GET` | `cloud-accounts` | `auth.View` | — | `200` `list{Data: []cloudAccountJSON}` — masked fields only. Query params (`known`): `provider`, `enabled` (`true`/`false`), `limit`, `cursor` (`cluster` implicitly allowed — ignore or validate cluster scope). |
| `POST` | `cloud-accounts` | `auth.Administer` | `cloud_account.create` | `201` single account JSON with `Location: /api/v1/cloud-accounts/{id}`. Supports `Idempotency-Key`. Body <= 64 KiB (`MaxBytesReader`), strict `DisallowUnknownFields` JSON decode. Reject raw secret fields in body with **400** and message `"Store secrets via /credentials with server secret encryption or use an env:/file: reference."` |
| `GET` | `cloud-accounts/{id}` | `auth.View` | — | `200` account JSON (`known()` no extra params). Returns `credentialSources` map (field -> `"env"` / `"file"` / `"stored-encrypted"` / `"none"`), `configured: true/false` per field, and non-secret identifiers (`roleArn`, `clientId`, `tenantId`, `impersonateServiceAccount`, `accountId`, `regions`, `parameters`). Never returns `clientSecret`, `externalId`, private key, or secret key material. |
| `PUT` | `cloud-accounts/{id}` | `auth.Administer` | `cloud_account.update` | `200` updated JSON. Requires `version` in body -> `409` on mismatch (`store.ErrConflict`). Changing `provider` is forbidden once created (`400` — provider is immutable; delete & recreate). |
| `POST` | `cloud-accounts/{id}/credentials` | `auth.Administer` | `cloud_account.credential_update` | `200` `{field, configured: true, source: "stored-encrypted", version: <new secret_version>}` — never echoes `value`. Body `{field: "azure.clientSecret", value: "...", version: <account version>}`. Validates field belongs to account's provider (e.g. `gcp.serviceAccountKey` rejected on AWS account with 400). Rejected with **409** or **400** (`code: "secrets_storage_disabled"`) if server has neither `--secrets-kms-key` nor `--secrets-key` configured, with clear remediation message to use `env:`/`file:` refs (return HTTP **400** with structured error code `secrets_storage_disabled` so scripts see consistent 4xx client precondition rather than server crash; use HTTP **400** for validation/precondition). |
| `POST` | `cloud-accounts/{id}/credentials/clear` | `auth.Administer` | `cloud_account.credential_clear` | `200` — body `{field, version}`; POST with explicit body rather than DELETE-with-body (consistent, proxy-safe). |
| `DELETE` | `cloud-accounts/{id}` | `auth.Administer` | `cloud_account.delete` | `204` or `200` empty object — require query param `confirm=<exact account name>` declared in `visit.known("confirm")` (HTTP **400** if missing/mismatched). Stop any running scans/jobs for its clusters first (`schedule.ErrBusy` / cancel context) or refuse with **409** `"A scan is running for a cluster on this account. Stop or wait for it first."` (prefer refusing cleanly with 409 — never kill a scan mid-write without explicit confirmation). |
| `POST` | `cloud-accounts/{id}/discovery` | `auth.Configure` | `cloud_account.discovery` | `202` `{job: cloudJobJSON}` + `Location: /api/v1/cloud-jobs/{id}`. Queues `cloud_jobs(kind='discovery')`. Refuse `409` if a discovery job is already running for this account. |
| `GET` | `cloud-jobs/{id}` | `auth.View` | — | `200` job JSON `{id, kind, status, progress, message, started_at, ended_at}`. |
| `POST` | `cloud-accounts/{id}/test` | `auth.Configure` (saved account — server uses stored refs, never sees returned secret) | `cloud_account.test` | `202` `{job: ...}` + `Location: /api/v1/cloud-jobs/{id}` (`kind='preflight'`). Rate-limited (max 1 running preflight per account -> `409` if busy). |
| `GET` | `cloud-clusters` | `auth.View` | — | `200` `list{Data: []cloudClusterJSON}`. `known("provider", "account", "region", "enrolled", "limit", "cursor")` (`account` = `cloud_accounts.id` numeric string or scope ID — specify `account_id` param to avoid confusion with scope ID: use `account` for scope ID string or `cloud_account` for DB row ID — pick **`cloud_account`** = DB row ID and `scope_id` = cloud account/project/subscription ID; clear names prevent confusion). |
| `POST` | `cloud-clusters/{id}/enroll` | `auth.Administer` | `cloud_cluster.enroll` | `201` or `200` enrolled cloud cluster JSON. Body `{schedule, timezone, namespaces, scan_images, enabled, version}` — assigns stable `target_name` and inserts into `console.targets` live (thread-safe via `console` lock — inspect how `console.targets` slice is mutated in existing target creation API `POST /api/v1/targets`? `console` must synchronize `targets` slice mutation with mutex — check existing `addTarget` / `console` locking in `console.go` and reuse its exact lock mechanism; race test with `-race` mandatory!). |
| `POST` | `cloud-clusters/{id}/scan` | `auth.Scan` | `scan.start` | `202` `{scan_id, cluster_id}` (or `409` `schedule.ErrBusy` `"A scan for this cluster is already running"` — reuse existing scan-start response style from `apiStartScan` in `api.go` — check `apiStartScan` response code/payload and mirror it exactly so clients integrating with KubeHunt's existing scan API get identical shape!). |
| `GET` | `cloud-clusters/{id}` | `auth.View` | — | `200` cluster detail incl. latest scan ID, `cloudCoverage` summary, `CloudState` summary fields, `lastTest` health. |
| `GET` | `cloud-clusters/{id}/evidence` | `auth.View` | — | `200` `list` of external `cloud_evidence` rows. `known("source", "severity", "state", "limit", "cursor")` — default excludes `state == "resolved"`? Default `state=active` with explicit `include_inactive=true` param (document in `known`). |
| `GET` | `cloud-clusters/{id}/context` | `auth.View` | — | `200` latest persisted `domain.CloudState` JSON (`cloud_scan_contexts` for latest succeeded scan) — powers resource detail drawers and graph inspectors. |

**Error envelope:** use existing `refuse(status, format, args...)` helper (`*problem` error -> `console.serve` formats error consistently with rest of API — check `server.go`/`console.go` `visit.fail`/`problem` JSON shape and never introduce a second error JSON schema). **405/404 handling:** Go 1.22 `ServeMux` method matching gives `405` automatically for wrong methods on known paths. `PUT`/`POST` bodies read with `http.MaxBytesReader` and strict `DisallowUnknownFields` decoder, rejecting trailing JSON tokens after the first object (`decoder.Decode(&struct{}{})` must return `io.EOF`).

### 2.2 `openapi.json` parity

Update `internal/web/openapi.json` with every new path, method, parameter (`in: query`, `required`, `schema`), request body `$ref` schemas (`components.schemas.CloudAccountCreate`, `CloudAccount`, `CloudCluster`, `CloudEvidence`, `CloudJob`, etc.), and standard `problem`/`list` schemas. Run existing OpenAPI route parity test — it compares `routeTable` with `openapi.json` and fails on missing/extra routes, methods, or undocumented query params (verify test checks `known` params or only path/method — document all query params regardless so the contract is complete).

---

## 3. CLI and `--config` YAML standards

### 3.1 Backwards-compatible YAML (`internal/cli/serve.go`)

Because `parseClusters` uses `yaml.NewDecoder` with **`decoder.KnownFields(true)`**, any unknown YAML key fails hard. Extend structs additively — never rename existing keys:

```go
type cloudAccountEntry struct {
    Name           string            `yaml:"name"`           // logical handle referenced by clusters
    Provider       string            `yaml:"provider"`       // aws | gcp | azure (required)
    AccountID      string            `yaml:"accountId"`      // expected AWS account ID / GCP project ID / Azure subscription ID
    TenantID       string            `yaml:"tenantId"`       // Azure Entra tenant ID (optional if default chain resolves)
    ClientID       string            `yaml:"clientId"`       // Azure managed identity / app client ID, or AWS principal tag
    RoleArn        string            `yaml:"roleArn"`        // AWS cross-account role ARN to assume
    ExternalID     string            `yaml:"externalId"`     // env:... or file:... reference (or literal ExternalId)
    AccessKeyID    string            `yaml:"accessKeyId"`    // optional static AWS key id (discouraged)
    SecretAccessKey string           `yaml:"secretAccessKey"` // env:... or file:... ONLY — reject raw secret strings containing no ":" prefix? For AWS secret keys containing ":"? AWS secret keys use base64url chars (A–Z a–z 0–9 + / =), they CAN contain characters but rarely ":"; still, require env:/file: for secrets in YAML to prevent plaintext accidents -> enforce prefix env: or file: on SecretAccessKey, ExternalID, ClientSecret, SA key path fields!
    ClientSecret   string            `yaml:"clientSecret"`   // env:... or file:...
    ProjectID      string            `yaml:"projectId"`      // GCP project ID (defaults to accountId)
    ServiceAccountEmail string       `yaml:"serviceAccountEmail"` // GCP SA impersonation target (WIF)
    WIFConfigFile  string            `yaml:"wifConfigFile"`  // path to external_account JSON file (non-secret config, but validate path)
    CredentialsFile string           `yaml:"credentialsFile"` // path to GCP SA key file (read locally, never stored in DB)
    Regions        []string          `yaml:"regions"`
    SubscriptionID string            `yaml:"subscriptionId"` // Azure subscription ID (defaults to accountId)
    Parameters     map[string]string `yaml:"parameters"`     // rule parameter overrides (threshold floors, allow lists)
}

// In parseClusters' anonymous struct:
//   CloudAccounts []cloudAccountEntry `yaml:"cloudAccounts"`
// In clusterEntry:
//   CloudAccount string `yaml:"cloudAccount"` // handle from cloudAccounts
//   CloudCluster string `yaml:"cloudCluster"` // cluster name or native ID (ARN / ARM ID / GKE cluster path)
//   CloudNativeID string `yaml:"cloudNativeID"` // optional exact native ID when name ambiguous
```

Validation rules in `parseClusters`:
1. Exactly one source per cluster entry: either (`kubeconfig` or `context` or default context) OR (`cloudAccount` non-empty and `cloudCluster` or `cloudNativeID` non-empty). If `cloudAccount` set together with `kubeconfig`, return clear error `"cluster %d: cloudAccount and kubeconfig are mutually exclusive"`.
2. `cloudAccount` handle must exist in `cloudAccounts` (or match a persisted `cloud_accounts.name` in DB when running server in DB-backed mode — for YAML startup `cloudAccounts` section defines them; persist/sync YAML-declared cloud accounts into `cloud_accounts` table on startup so `/clouds` UI and API show YAML-configured accounts too! Mark them `source: yaml`? Add `managed_by TEXT NOT NULL DEFAULT 'db'` column or store `config_json.managedBy = "yaml"` so UI displays "Managed by config file — edit `--config` to change" read-only badge for YAML-managed accounts, preventing confusing edits in UI that get overwritten on restart. **Yes — standard rule: YAML-defined cloud accounts are read-only in UI (`managedBy: "yaml"`), UI edits return HTTP 409 with `"This cloud account is defined in the server's YAML configuration file. Edit the config file to change it."`** Add `managed_by TEXT NOT NULL DEFAULT 'db'` column to `cloud_accounts` DDL.)
3. `schedule` and `timezone` reuse existing fields on `clusterEntry` — `clusterTarget` scheduling mechanism (`internal/schedule`) already runs `clusterTarget` periodically. `namespaces`, `images`, `allowPartial` reuse existing fields. `allowExecCredential` is **ignored/rejected (`true`) for cloudAccount-backed clusters** because native cloud token minting never uses exec plugins (`400` config error `"allowExecCredential is not used with cloudAccount targets"`).
4. Secret reference fields (`externalId`, `secretAccessKey`, `clientSecret`): accept `env:NAME` or `file:NAME` (resolved via `03` sandbox rules); allow literal `externalId` only from admin local config? To keep validation simple and safe, accept literal external ID in YAML only with a warning? Keep strict `env:`/`file:` for secrets and allow ExternalId literal in YAML since ExternalId in AWS is a shared secret/confused-deputy guard — treat as secret -> require `env:`/`file:` in web API, allow literal in local YAML file read at process start (file itself has filesystem perms) with docs recommending `env:`/`file:`.

### 3.2 CLI flags & subcommands

- `kubehunt serve`:
  - New flags: `--cloud-secrets-dir` (default = `--notify-secrets` directory value or `<data>/secrets` — document exact resolved default), `--secrets-kms-key` (KMS key ARN for envelope encryption), `--secrets-key` (`env:KUBEHUNT_MASTER_KEY` or `file:...`), `--cloud-scan-concurrency` (default `4`, min 1 max 32), `--cloud-timeout` (Go duration string e.g. `"90s"`, default `90s`).
  - Existing `--config`, `--schedule`, `--timezone` continue to work unchanged.
- `kubehunt scan cloud` (Phase 2 CLI subcommand mirroring `scan cluster` in `internal/cli/root.go`):
  - Flags: `--provider aws|gcp|azure` (required), `--cluster NAME_OR_ARN` (required unless `--discover` lists), `--region`, `--role-arn`, `--external-id SOURCE`, `--project-id` (GCP), `--subscription-id` (Azure), `--tenant-id` (Azure), `--namespace/-n` (repeat or comma-separated), `--images`, `--output/-o` (`terminal`, `json`, `sarif` — reuse `internal/report/machine` and `terminal` exporters!), `--severity` threshold (`--fail-on` gate parity with `scan cluster` so CI pipelines can fail builds on cloud findings!).
  - `kubehunt cloud discover --provider aws ...` / `kubehunt cloud preflight ...` convenience read-only commands (Phase 2). Output machine JSON or human table; secrets never printed.

---

## 4. Persistence & runtime registration of `clusterTarget`s for cloud clusters

Current flow (`internal/cli/serve.go` -> `web.Options.Clusters` -> `console.addTarget(name, scanner, scanOptions)`):
- Each `web.Cluster` has `Name`, `Scan app.ScanOptions`, `Schedule`, `Timezone`, `AuditLog`.
- `ScanOptions` carries `Kubeconfig`, `Context`, `Namespaces`, `AllowExecCredential`, `AllowPartial`, `Images`, `CodePath`, `Rules` (set inside `perform`). Add `Cloud *CloudScanSpec` to `app.ScanOptions` (per `01` §3.3).
- `CloudScanSpec` carries `CloudClusterRowID int64` (FK to `cloud_clusters`) and `AccountRowID int64` (`cloud_accounts`) — **never serialize credentials into `ScanOptions` or `ClusterState` JSON**. `CloudClientProvider` (implementing `kubeclient.Provider`) resolves credentials lazily inside `Connect` from `store` + `cloud_secrets` decryptor via a resolver callback, keeping raw secrets in short-lived memory.

Startup loading order (documented for implementer):
1. Open store & run migrations (`0014`).
2. Build the secret decryptor (`KMS` or local master key) and `CloudCredentialResolver`.
3. Sync YAML `cloudAccounts` into `cloud_accounts` rows (`managed_by = 'yaml'` — upsert by name, validate `scope_id` consistency). Upsert their listed static clusters into `cloud_clusters` and link the corresponding `web.Cluster` config to them (`enrolled = 1`, `target_name` = YAML `clusters[].name` — preserving exact user-facing target names from `--config`!).
4. Build `console.targets` from:
   - Classic `web.Options.Clusters` with `Kubeconfig`/`Context` (existing `DefaultProvider`).
   - DB-enrolled cloud clusters (`cloud_clusters` where `enrolled = 1 AND enabled = 1`) not already represented by YAML static clusters (match by `target_name` or `native_id` + `account_id` — never create duplicate `clusterTarget`s). Set `web.Cluster.Scan.Cloud` and a custom `Scanner.Clients` provider per target (or a shared provider that switches on `options.Cloud` inside `Connect` — **cleaner:** `kubeclient.DefaultProvider` handles both when `options.Cloud != nil` by delegating token minting to a `CloudTokenMinter` interface injected via `kubeclient.Options` or a package-level registry? Avoid global mutable registries — inject a `kubeclient.Provider` wrapper `cloud awareProvider` on the per-target `app.Scanner` or construct one shared `app.Scanner` whose `Clients` is `cloudClientProvider{inner: DefaultProvider, resolver: ...}` — since `app.Scanner` instance can be shared across targets if `Clients` dispatches on `ScanOptions.Cloud` and `Rules`/`Collector` are stateless across calls — check `Scanner` fields: `Clients`, `Collector`, `Rules`, `GraphBuilder`, `Correlator` are all stateless per-call (`engine.Engine` holds immutable slice `rules`; `NewClusterCollector()` — verify `clusterCollector` holds no per-scan mutable state — if collector holds no mutable fields, sharing one `Scanner` across targets is fine; otherwise one `Scanner` per `clusterTarget` — today `addTarget` passes `console`'s scanner shared, see `target.scanner` — verify thread safety and run `-race` test).
5. Scheduling: per-cluster `schedule` + `timezone` override (`cloud_clusters.schedule` / `timezone`) takes precedence over global `--schedule` when non-empty; empty inherits global `--schedule`. A cluster with neither `schedule` nor global `--schedule` runs manually only (`Scan now`).

### 4.1 `clusterTarget` reuse vs separate cloud target type

Reuse `clusterTarget` unchanged! `clusterTarget` already holds:
- `name`, `scanner app.ClusterScanner`, `scanOptions app.ScanOptions` (which now carries `Cloud`), `csrfToken`, `mu sync.RWMutex`, `targetState` (`ClusterID`, `ScanID`, `Scanning`, `Result`, `LastError`, `StartedAt`, `CompletedAt`).
- `begin`/`perform` already persist `store.Scan` via `tx.StartScan` and `history.Record(...)` and call `database.EndScan` with `ScanFailed`/`ScanInterrupted` on error, and `defer target.console.connections.Wake()` so SIEM connectors wake up after every scan automatically!
- One small addition inside `perform` after successful `history.Record(saving, database, id, result)`:
  - Upsert `cloud_scan_contexts` (`scan_id = id`, `cloud_cluster_id` from `options.Cloud.CloudClusterRowID`, `context_json` from `result.State.Cloud`, `coverage` computed from cloud `RuleCoverage` statuses, `summary` JSON counts by `CloudCategory`).
  - Link `cloud_clusters.cluster_id` to `recorded.ClusterID` (the `store.Cluster` ID from `history.Record` — check `store.Scan` fields returned by `history.Record` — `recorded` is `store.Scan` with `ClusterID` field; set `cloud_clusters.cluster_id` once `recorded.ClusterID != ""`).
  - Refresh `external` evidence optional imports on schedule (trigger separate bounded import step after main scan — never block finding persistence on an optional Security Hub API outage: persist native findings first, then run external evidence import asynchronously and record its outcome separately in `cloud_evidence.read_at` / job status).

---

## 5. Job execution, retries, and timeouts

- **Preflight (`kind='preflight'`) and Discovery (`kind='discovery'`) run in background goroutines** owned by `console` job manager (`context.WithTimeout(console.root, timeout)`):
  - Preflight timeout: default **2 minutes** for connection checks (fast probes finish in seconds; if Azure RBAC assignment propagation delays detected — initial probe `403` followed by retries — allow up to **10 minutes** when caller passes `?waitForPropagation=true` or wizard auto-polls up to 10 min with user-facing propagation hint). Default job timeout **5 minutes**, hard max **10 minutes**; server shutdown cancels `context` and on next startup any `cloud_jobs` with `status IN ('queued','running')` are marked `'failed'` with `message = 'KubeHunt restarted while this job was running'` (mirrors `scans` `interrupted` convention without adding statuses to existing `scans` CHECK).
  - Discovery timeout: **3 minutes** per cloud account (covering up to ~10 regions / subscriptions with bounded concurrency — parallel discovery across regions with worker pool size 4, each region's `List` timeout 30s).
- **Bounded retry policy:**
  - Only retry idempotent `GET`/`List` cloud reads on: HTTP `429` (respect `Retry-After` header seconds or duration — AWS/GCP SDK errors expose `Retry-After` in response metadata), HTTP `500`/`502`/`503`/`504` (provider transient server errors), and network `net.Error` where `Timeout() || Temporary()` (or connection reset/EOF before response headers received).
  - Never retry `403 Forbidden` / `401 Unauthorized` / `InvalidClientTokenId` / `AccessDenied` inside the scan loop (retrying auth denials only burns rate budget — surface immediately with precise permission name). Exception: **preflight propagation wait mode** explicitly opted into by wizard, where `403` retries on fixed 15s interval up to configured max — isolated to preflight job code only.
  - Backoff: full jitter exponential `sleep = rand(0, min(cap, base * 2^attempt))` with `base = 500ms`, `cap = 20s`, max 4 attempts; context cancellation aborts sleep immediately (`select { case <-timer.C: case <-ctx.Done(): }`).
  - At end of scan with `context.DeadlineExceeded` or parent cancel: record scan `ScanInterrupted` when `ctx.Err() != nil` (existing `target.go` behavior does this — verify cloud collector respects `ctx` cancellation on every cloud SDK call and loop iteration by checking `ctx.Err()`).

---

## 6. Cloud API rate limits & caching per scan

Promote `golang.org/x/time/rate` to direct dependency. Create per-`CloudAccount` rate limiter registry (`sync.Map` keyed by `accountRowID + "/" + region` for regional AWS services, `accountRowID + "/global"` for IAM/SCC):

| Cloud API family | Default token bucket rate (req/s) | Burst | Notes |
| --- | --- | --- | --- |
| AWS EKS (`Describe*`, `List*`) | 10 | 20 | `DescribeNodegroup` N+1 across node groups parallelized max 5 concurrent within limiter. |
| AWS EC2 (`Describe*`) | 20 | 40 | `DescribeSecurityGroups` batch group IDs per call where possible; respect `maxResults` pagination. |
| AWS ELB (`Describe*`) | 10 | 20 | Batch 20 ARNs per `DescribeListeners`/`DescribeTags`. |
| AWS IAM (`GetRole`, `GetPolicy*`) | 15 | 30 | Memoize `GetRole(roleArn)` and `GetPolicyVersion(policyArn, defaultVersionId)` **per scan run** in `Collect` context cache (many roles share the same managed policy — cuts IAM calls by 5–20x). |
| AWS KMS (`DescribeKey`, `GetKeyRotationStatus`) | 20 | 40 | Memoize per `keyArn` per scan run (many EKS clusters share CMKs). |
| GCP Container API | 15 | 30 | Respect per-project `container.googleapis.com` read quotas; on 429 honor `Retry-After` (default 2s if missing). |
| GCP IAM / STS | 10 | 20 | Token source handles its own caching of OAuth2 access tokens (~1h TTL — never mint a new OAuth token per API call!). |
| Azure ARM management | 10 | 20 | Respect `429` + `Retry-After` (and `x-ms-ratelimit-remaining-subscription-reads` header monitoring: when remaining < 50, halve local rate limiter dynamically until header recovers). |
| Azure Resource Graph | 5 | 10 | ARG has stricter per-principal throttling; always page with `$skipToken`. |

Circuit breaking (simple, deterministic): if a specific cloud endpoint returns 3 consecutive `5xx` or timeouts within 15s, pause that cloud endpoint for 30s (`circuitOpenUntil`) and immediately record a `CloudCollectionGap` for the affected families rather than letting 20 node groups each wait 3 retry timeouts. On next scheduled scan circuit is closed. Document circuit state in scan's `CloudState.Gaps[].Reason` so operators know why a check didn't run.

---

## 7. Partial failure semantics and non-resolution guarantees

This is the highest-stakes correctness rule in cloud posture scanning — getting it wrong causes dashboards to falsely report "fixed!" during an AWS outage.

1. **K8s API completely unreachable** (`Connect` fails or `Collector.Collect` returns error): `app.Scanner.Scan` returns error -> `clusterTarget.perform` calls `tx.EndScan(id, store.ScanFailed, redactedMsg)` (or `ScanInterrupted` on context cancel). No previous findings are resolved; UI displays `"Last scan failed"` badge with error tooltip (existing Overview behavior — extend with cloud error hint).
2. **K8s API succeeds; cloud control-plane API partially fails** (e.g. IAM `AccessDenied` on `iam:GetRolePolicy`, or EC2 throttling exhausted retries, or GKE `missing_zones` non-empty):
   - `Scan` completes and `EndScan` records status `'succeeded'` (within SQL `CHECK` constraint!) with `gaps` count incremented (number of `state.Gaps` including merged cloud gaps — verify `history.Record` computes `gaps` from `len(result.State.Gaps)` — merging `CloudState.Gaps` into `state.Gaps` makes `scans.gaps` reflect cloud gaps automatically!).
   - Each failed cloud capability's synthetic `ResourceKind` is in `state.Gaps` -> `engine.assess` marks affected rules `not_assessed` (or `partial` for degrading ones) -> `scan_checks` rows record `status = 'not_assessed'`, `checked = 0`, `failed = 0`.
   - **Non-resolution contract:** `history` must treat any rule with `RuleCoverage.Status == domain.CoverageNotAssessed` (or rules whose objects were not in `Scope` / not observed per `clusters.observed` and `CrossNamespace` logic) as **unassessed, leaving prior open findings open and marking observation freshness `not_observed`** (UI drawer already has `not_observed` amber notice: *"The last scan could not check this object again, so KubeHunt does not know if the problem is still there."* — verified in `findings.html` research!). Add explicit regression tests in `internal/history` proving: scan 1 finds `KSCAN-EKS-101` open -> scan 2 has `IAM` or `EKS DescribeCluster` 403 -> `KSCAN-EKS-101` finding stays `StateOpen` with `not_observed` (or unassessed) status and is **never** moved to `StateResolved`. Also for `CoveragePartial` rules: do not auto-resolve prior findings for objects in the unassessed part (rule-level `CrossNamespace` or cloud partial rule `Unassessed` list `RuleCoverage.Unassessed []UnassessedObject` exists on `RuleCoverage`! `UnassessedObject` struct (`Resource`, `Reason`) is already in `domain` and stored via `store.RuleResult.Unassessed` (`len(rule.Unassessed)`) — **use `RuleCoverage.Unassessed` populated by rules or collector for specific cloud objects that could not be checked** so `history` knows exactly which `cloud_clusters`/SG/node group resources weren't verified!). Extend `history` rule-observation logic to respect `RuleCoverage.Unassessed` for cloud `ResourceKind`s and write regression tests.
3. **Display non-resolution in fleet view:** when cloud context coverage is `partial` or `not_assessed`, Overview cloud cluster cards must show **amber `Partial data` badge** beside finding counts and compliance scores (`Coverage%` bar) — never a clean green `0` critical indicator without the badge (borrows Wiz connector-health pattern and Prisma freshness notes).
4. **Deletion & retirement of `CloudCluster`:** removing a cluster from enrollment (`enrolled = 0`) stops future scheduled scans on that target but **keeps** its `cluster_id` link and historical findings (last scan results stay visible with `"Not scanned on schedule"` note and growing `Last scan X days ago` age badge — never auto-resolve its findings as a side effect of un-enrolling). Removing a `CloudAccount` (deleting credentials) detaches future scans and leaves prior findings untouched with explicit `"Cloud account removed"` label in cluster context.

---

## 8. Cloud audit log ingestion into `detect.Service`

KubeHunt already has an HTTP audit-log ingestion endpoint and detection engine (`internal/detect`):
- Prefix: `ingestPrefix = "/api/v1/ingest/"` -> exact route path `/api/v1/ingest/audit/{name}` (`server: .../ingest/audit/<url.PathEscape(name)>` in `signals.go:789`).
- Permission: `auth.Ingest` — create a dedicated KubeHunt API key with only the `ingest` permission for each cloud log forwarder. Rotate via API key management UI (`keys` page / `internal/store/apikeys.go`).
- Body format accepted by `detect.Read(io.Reader)` (verified comment & error string):
  1. `audit.k8s.io/v1` **`EventList`** (`{"apiVersion":"audit.k8s.io/v1","kind":"EventList","items":[...]}`),
  2. A JSON array of `audit.k8s.io/v1` `Event` objects,
  3. Consecutive JSON events (newline-delimited JSON) of `audit.k8s.io/v1`.
  - Non-audit events count into `Batch.Broken`; events of other stages (e.g. RequestReceived stage if not filtered — K8s webhook sends `ResponseComplete` stage events; cloud logs include multiple stages!) count as `Skipped` (`batch.Skipped`). **Cloud forwarders SHOULD send only `ResponseComplete` stage events** (`stage == "ResponseComplete"` — audit policy on EKS/GKE/AKS may log other stages) or let KubeHunt skip them (`Skipped` counter handles it, but shipping skipped stages wastes bandwidth and inflates `PerMinute` count). Prefer filtering `stage == "ResponseComplete"` at the forwarder (or include all stages and verify `detect` handles them cleanly — test both in integration test).
- Limits (`internal/detect/service.go` — exact constants):
  - `LargestBody = 10 << 20` (10 MiB max HTTP body — `console.maxBody` allows `detect.LargestBody` on `ingestPrefix`). Forwarder chunks requests to **<= 5 MiB uncompressed** (or gzip? If `detect`/`signals.go` handler only reads raw body via `io.Reader` without gzip decompression, do not assume gzip — verify `signals.go` ingest handler for `Content-Encoding: gzip` handling before enabling gzip; default uncompressed JSON <= 5 MiB per POST).
  - `PerMinute = 100_000` events per cluster per minute (`room`/`Refuse` — `ErrTooMany` -> HTTP **429** response via `Refuse`). Forwarder must buffer locally and retry on HTTP `429` with backoff; persistent saturation means cluster audit volume >100k/min -> raise via documented server setting (Phase 3: make `PerMinute` and `Silence` configurable via settings/flags rather than constants; for Phase 1 document hard ceiling and size accordingly).
  - `Silence = 15 * time.Minute`: `detect` considers a log "broken" if no events arrive for 15 minutes. On low-activity dev clusters (or `kube-audit-admin` filtering out get/list on quiet clusters), a cluster may legitimately produce zero events for 15 minutes. Phase 3 standard: add per-cluster ingest option `heartbeat` or configurable silence window (default 15m preserved for compatibility; set cloud default 60m on low-volume clusters via ingest profile config once implemented). Document this behavior explicitly so forwarders aren't blamed for false "log broken" alerts — forwarder should **not** fabricate synthetic fake Kubernetes audit events to prevent silence (never fake audit events — fabricating audit events pollutes detections! Instead adjust `Silence` config on server side).

### 8.1 Forwarder reference designs (documented in onboarding "Audit logs" tab — KubeHunt does not create AWS Lambda/Azure Functions/GCP PubSub resources automatically in Phase 1; it provides Terraform snippets the admin reviews and applies)

| Cloud | Native audit source | Forwarder architecture (Terraform snippet provided) | Data transform |
| --- | --- | --- | --- |
| **AWS EKS** | CloudWatch Logs log group `/aws/eks/<cluster>/cluster` (requires `audit` log type enabled — `KSCAN-EKS-401` tells user to enable it first). | Option A (simplest, recommended): **CloudWatch Logs Subscription Filter -> AWS Lambda (`provided.al2023` or python runtime) -> KubeHunt HTTPS endpoint.** Lambda unpacks base64+gzip CloudWatch envelope, iterates `logEvents[].message` (each message is a JSON string of one K8s audit Event), parses JSON, filters `stage == "ResponseComplete"` (optional parameter), batches into JSON array `[...]` of `audit.k8s.io/v1` events <= 5 MiB, POSTs to `https://<kubehunt>/api/v1/ingest/audit/<url.PathEscape(clusterTargetName)>` with `Authorization: Bearer <ingest-api-key>` read from **AWS Secrets Manager** (Lambda IAM role granted `secretsmanager:GetSecretValue` only on that secret ARN). Handle HTTP 429/5xx from KubeHunt by throwing to trigger Lambda retry with CloudWatch retry policy / DLQ on destination config (configurable Dead Letter Queue SQS — recommend optional DLQ in Terraform). | `logEvents[].message` strings -> parse each JSON object -> JSON array of `audit.k8s.io/v1` objects. Discard non-JSON lines via count metric (do not silently swallow errors — log count to CloudWatch). |
| **GCP GKE** | Cloud Logging Kubernetes audit log entries (`logName` = `projects/<proj>/logs/cloudaudit.googleapis.com%2Factivity` and `%2Fdata_access` — **verify exact GKE audit log IDs from current GKE audit logging docs before generating Terraform filter**: GKE audit logs are under `cloudaudit.googleapis.com` `activity` (Admin Activity) and `data_access` (Data Access) log IDs for `resource.type="k8s_cluster"`. Include `resource.type="k8s_cluster"` in sink filter to avoid shipping non-GKE GCP audit logs!). | Cloud Logging **Log Router Sink -> Pub/Sub topic -> Cloud Run service (or Cloud Function gen2 push subscription)** -> KubeHunt HTTPS endpoint. Sink writer identity gets `roles/pubsub.publisher` on topic only; Pub/Sub push authenticates to Cloud Run via OIDC token (`roles/run.invoker` on Cloud Run service account); Cloud Run holds KubeHunt ingest API key in **Secret Manager** env ref (`secretKeyRef` on Cloud Run container — env from secret, never in container image/args). | Pub/Sub message `data` (base64 JSON) is the Cloud Logging `LogEntry` JSON -> extract `entry.protoPayload`? Cloud Logging Pub/Sub sink delivers serialized `LogEntry` JSON where audit payload is in `protoPayload` (structured `google.cloud.audit.AuditLog` protobuf JSON) **NOT** native `audit.k8s.io/v1` `Event` schema! **Important conversion note:** GCP Cloud Audit Logs use `AuditLog` (`protoPayload`: `serviceName: "container.googleapis.com"`, `methodName`, `resourceName`, `authenticationInfo.principalEmail`, `requestMetadata.callerIp`, `request`, `response`, `status`) — **field names differ from `audit.k8s.io/v1`** (`verb` vs `methodName`, `user.username` vs `principalEmail`, `objectRef` vs `resourceName`). Forwarder must map `protoPayload` fields into `audit.k8s.io/v1` shape: `verb` from `methodName` (or K8s audit original via `metadata` if present), `user.username` = `authenticationInfo.principalEmail`, `requestURI` / `objectRef` from `resourceName` / `request` labels, `responseStatus.code` from `status.code`, `stage` = `"ResponseComplete"`, `requestReceivedTimestamp` from `timestamp` — and unit-test with real GCP `LogEntry` JSON fixture verifying `detect.Read` counts `Broken == 0`. Flag `Timestamp` & `verb` fidelity so `detect` accuracy documented. (Alternative Phase 3: teach `detect.Read` to natively understand Cloud Audit Log `AuditLog` JSON via explicit schema tag — cleaner long-term and avoids lossy field mapping in forwarder! Recommend native `detect` parser support in Phase 3 and label forwarder mapping as transitional.) |
| **Azure AKS** | Diagnostic Settings on AKS with category `kube-audit` (preferred for read visibility — KubeHunt `detect` rules on secret `get` require reads!) or `kube-audit-admin` (cheaper, read signals partial), destination **Event Hub**. | Diagnostic Settings (Event Hub namespace + hub created via Terraform) -> **Azure Function (Consumption or Flex, EventHub trigger)** -> KubeHunt HTTPS endpoint. Function identity (managed identity) gets `Azure Event Hubs Data Receiver` RBAC role scoped to the Event Hub only; KubeHunt ingest API key stored in **Azure Key Vault** (referenced via Function `@Microsoft.KeyVault(SecretUri=...)` app setting — native Azure Key Vault references on Functions) or Container App secret ref. | AKS Event Hub records contain JSON events (with `records` wrapper or per-event JSON depending on resource-specific vs legacy export — verify actual Event Hub message envelope from AKS diagnostic settings doc/sample — AKS diagnostic logs sent to Event Hub arrive as JSON with `records` array of log records where `record`/`properties` or flattened `log` field holds audit fields; write fixture-based unit test on captured sample and map to `audit.k8s.io/v1` — if payload is raw audit event JSON under property, extract verbatim so `detect.Read` parses native `audit.k8s.io/v1` with zero field renaming!). |

**General forwarder rules:**
- KubeHunt server URL from Terraform input must be `https://` (allow `http://` only on loopback/private explicitly flagged dev setting — default require HTTPS with valid certificate; never skip TLS verify in Lambda/Function HTTP client).
- Every batch includes header `User-Agent: kubehunt-cloud-forwarder/1.0 (<cloud>)` and `Authorization: Bearer <ingest-key>`; never put API key in query parameter (`?token=...` — query strings get logged in proxies).
- Forwarder response handling: `2xx` -> ack/delete messages; `401`/`403` -> alert loudly (send CloudWatch/Cloud Monitoring alert metric `KubeHuntIngestAuthFailures` — never drop silently, never retry hot-looping on 401); `429`/`5xx`/network timeout -> exponential backoff retry bounded by max message retention (Lambda/CloudWatch retries, Pub/Sub ack deadline extension with dead-letter topic after 5 attempts recommended so poison messages don't block queue).

---

## 9. Tests required for data model, API, and orchestration

1. **Migration tests (`internal/store/migration_test.go` pattern):** open fresh DB -> migrate to latest -> insert `cloud_accounts` + `cloud_secrets` + `cloud_clusters` + `cloud_scan_contexts` + `cloud_evidence`; enforce `UNIQUE` constraints and `ON DELETE` behaviors; open pre-`0014` DB copy (construct by running `0001`–`0013` SQL or migration step table — follow existing `migration_test.go` method) and migrate forward preserving existing `clusters`/`findings` rows.
2. **Optimistic concurrency:** two `UpdateCloudAccount` calls with same `version` -> second returns `store.ErrConflict` -> API `PUT` returns HTTP 409 JSON `problem`.
3. **API parity & validation:** `openapi.json` parity test passes; unknown query param -> HTTP 400 naming valid params; `limit=0`, `limit=1001`, `cursor=abc` -> HTTP 400; extra unknown JSON field in POST body -> HTTP 400; >64 KiB body -> HTTP 413 (or consistent 4xx used by KubeHunt `maxBody` — match existing oversized body status code from `console.go` tests).
4. **Secrets never leak via API:** POST secret via `/credentials` -> GET `/cloud-accounts` and `/cloud-accounts/{id}` and `/cloud-clusters` and `/audit` (`auth.Audit` audit log endpoint) — assert secret canary string appears nowhere in response body of any of them or in SQLite file bytes (`strings.Contains(string(rawDBBytes), canary)` on SQLite file after `VACUUM`/checkpoint — **strong byte-level proof that encrypted secrets never hit the SQLite file in plaintext!** Use `PRAGMA wal_checkpoint(TRUNCATE)` before reading DB file in test so WAL doesn't retain transient bytes — note SQLite pages may still hold freed plaintext if ever inserted unencrypted -> also ensure raw value never touched SQLite driver at all, so no plaintext page ever exists; test raw DB + WAL bytes with `wal` checkpoint before/after insert to prove absence).
5. **Non-resolution on partial cloud failure:** history test (§7.2) proving `not_assessed` cloud rules leave prior open findings open.
6. **Rate limiter & retry tests:** fake clock (`testing/synctest` in Go 1.26 — Go 1.26 available — or injected `clock` interface; prefer injected small clock interface to avoid test complexity with SQLite goroutines) proving max attempts = 4, `403` never retried, `Retry-After: 3` respected, context cancellation interrupts backoff <10ms.
7. **Restart recovery:** enqueue `cloud_jobs` row with `status='running'`, close & reopen store -> startup recovery marks it `failed` with restart message.
8. **YAML round-trip:** `--config` with new `cloudAccounts` + `cloudAccount`/`cloudCluster` parses and rejects unknown keys (`KnownFields(true)` regression), rejects `kubeconfig` + `cloudAccount` together, rejects raw secret strings on secret reference fields where `env:`/`file:` required.
