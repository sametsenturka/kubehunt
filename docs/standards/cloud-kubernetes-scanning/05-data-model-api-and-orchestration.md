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
  draft         INTEGER NOT NULL DEFAULT 0 CHECK (draft IN (0, 1)), -- wizard in-progress rows excluded from default lists; cleaned up after 7 days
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
CREATE INDEX idx_cloud_accounts_active ON cloud_accounts(draft, enabled);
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

Why columns instead of JSON `Payload` search: `internal/query/field.go` `Column` expressions compile to parameterized SQL columns (`"Text from a person never enters the SQL"`). Adding `provider`, `cloud_account` (holds AWS account ID / GCP project ID / Azure subscription ID), `region`, and `cloud_platform` as indexed `TEXT` columns lets query fields `provider:aws`, `account:123456789012`, `region:eu-north-1`, `cloud_platform:eks` filter in SQL directly via `store.FindingQuery` conditions instead of slow post-filtering in Go. Populate them in `history/observe.go` from `result.State.Cloud` when non-nil (`provider` = `Cloud.Provider`, `cloud_account` = `Cloud.ScopeID`, `region` = `Cloud.Region`, `cloud_platform` = `Cloud.Platform`, `""` for non-cloud scans).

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
  - **Deterministic schedule stagger on default recurring schedules (anti-thundering-herd):** research on Kubescape shows CronJobs stamped `"0 8 * * *"` across many clusters hit the API simultaneously; Kubescape avoids it with deterministic SHA-256 per-cluster minute/hour offsets. KubeHunt standard: when an admin picks a default daily/hourly preset in the onboarding UI (or YAML omits `schedule` while server global `--schedule` is set), compute a deterministic minute offset `m = int(sha256(targetName)[0]) % 60` at enroll time and **store the jittered cron string directly** into `cloud_clusters.schedule` (e.g., user picks daily 02:00 -> stores `"17 2 * * *"` for minute 17). Because the stored schedule is a real cron expression, existing `internal/schedule` and the `Next scan` UI column compute exact real timestamps with zero new scheduling engine — and admin sees the exact schedule in the UI. Never modify a cron expression the admin explicitly typed by hand. Limit simultaneous scheduled cloud scans via existing scan concurrency caps (`01` §8).
  - **Namespace scope default — include `kube-system`:** unlike Snyk Controller's `kube-*` default exclusion (which skips `kube-system` and OpenShift namespaces), KubeHunt's default namespace scope is **all namespaces** (consistent with existing `kubehunt scan cluster` on `b010c15`). Cluster-critical privileged workloads and cloud CSI/CNI DaemonSets often run in `kube-system` — excluding them silently would create dangerous blind spots. If an admin configures namespace exclusions, `internal/web` preflight/review UI warns when `kube-system` is excluded (see `11`).