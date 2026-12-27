-- Scan history and finding lifecycle.
CREATE TABLE clusters (
  id         TEXT PRIMARY KEY,
  name       TEXT NOT NULL,
  context    TEXT NOT NULL,
  server     TEXT NOT NULL,
  first_seen INTEGER NOT NULL,
  last_seen  INTEGER NOT NULL,
  -- For each kind of object, the namespaces that a scan has read. An object is
  -- only new if an earlier scan could have seen it.
  observed   TEXT NOT NULL DEFAULT '{}'
);

-- A failed scan can end before the cluster is known, so cluster_id is optional
-- and target holds the configured context.
CREATE TABLE scans (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  cluster_id   TEXT REFERENCES clusters(id) ON UPDATE CASCADE,
  target       TEXT NOT NULL,
  scope        TEXT NOT NULL DEFAULT '[]',
  modules      TEXT NOT NULL DEFAULT '[]',
  status       TEXT NOT NULL CHECK (status IN ('running', 'succeeded', 'failed', 'interrupted')),
  trigger      TEXT NOT NULL,
  actor        TEXT NOT NULL,
  version      TEXT NOT NULL,
  started_at   INTEGER NOT NULL,
  ended_at     INTEGER,
  error        TEXT NOT NULL DEFAULT '',
  gaps         INTEGER NOT NULL DEFAULT 0,
  rules        INTEGER NOT NULL DEFAULT 0,
  score        INTEGER,
  open         INTEGER NOT NULL DEFAULT 0,
  critical     INTEGER NOT NULL DEFAULT 0,
  high         INTEGER NOT NULL DEFAULT 0,
  exploited    INTEGER NOT NULL DEFAULT 0,
  opened       INTEGER NOT NULL DEFAULT 0,
  reopened     INTEGER NOT NULL DEFAULT 0,
  resolved     INTEGER NOT NULL DEFAULT 0,
  not_observed INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX scans_target ON scans(target, id);
CREATE INDEX scans_cluster ON scans(cluster_id, status, id);

CREATE TABLE scan_snapshots (
  scan_id INTEGER PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
  result  BLOB NOT NULL
);

CREATE TABLE findings (
  id              TEXT PRIMARY KEY,
  cluster_id      TEXT NOT NULL REFERENCES clusters(id) ON UPDATE CASCADE,
  key             TEXT NOT NULL,
  source          TEXT NOT NULL,
  rule            TEXT NOT NULL,
  title           TEXT NOT NULL,
  severity        TEXT NOT NULL,
  severity_rank   INTEGER NOT NULL,
  category        TEXT NOT NULL,
  kind            TEXT NOT NULL,
  namespace       TEXT NOT NULL,
  name            TEXT NOT NULL,
  object          TEXT NOT NULL,
  team            TEXT NOT NULL DEFAULT '',
  risk            INTEGER NOT NULL DEFAULT 0,
  exposed         INTEGER NOT NULL DEFAULT 0,
  image           TEXT NOT NULL DEFAULT '',
  package         TEXT NOT NULL DEFAULT '',
  fix_available   INTEGER NOT NULL DEFAULT 0,
  exploited       INTEGER NOT NULL DEFAULT 0,
  cvss            REAL NOT NULL DEFAULT 0,
  epss            REAL NOT NULL DEFAULT 0,
  state           TEXT NOT NULL CHECK (state IN ('open', 'resolved', 'not_observed')),
  first_seen      INTEGER NOT NULL,
  last_seen       INTEGER NOT NULL,
  resolved_at     INTEGER,
  reopened_count  INTEGER NOT NULL DEFAULT 0,
  observed_scope  TEXT NOT NULL,
  payload         BLOB NOT NULL,
  version         INTEGER NOT NULL DEFAULT 1,
  UNIQUE (cluster_id, key)
);
CREATE INDEX findings_state ON findings(state, severity_rank DESC, risk DESC);
CREATE INDEX findings_object ON findings(cluster_id, object);
CREATE INDEX findings_rule ON findings(rule);

CREATE TABLE finding_events (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  scan_id    INTEGER,
  type       TEXT NOT NULL,
  at         INTEGER NOT NULL,
  actor      TEXT NOT NULL DEFAULT '',
  before     TEXT NOT NULL DEFAULT '',
  after      TEXT NOT NULL DEFAULT ''
);
CREATE INDEX finding_events_finding ON finding_events(finding_id, id);
CREATE INDEX finding_events_time ON finding_events(at, type);

-- The periods in which a finding was open. Every trend comes from these rows, so
-- a point in a chart and the list behind it always have the same count. The
-- first scan of a cluster finds what was already there, so its rows are marked
-- as the baseline and do not count as new.
CREATE TABLE finding_periods (
  finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  opened_at  INTEGER NOT NULL,
  closed_at  INTEGER,
  baseline   INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (finding_id, opened_at)
) WITHOUT ROWID;

-- The security-relevant settings of cluster objects. Values of environment
-- variables, ConfigMaps, and Secrets are never read.
CREATE TABLE resources (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  cluster_id  TEXT NOT NULL REFERENCES clusters(id) ON UPDATE CASCADE,
  object      TEXT NOT NULL,
  kind        TEXT NOT NULL,
  namespace   TEXT NOT NULL,
  name        TEXT NOT NULL,
  team        TEXT NOT NULL DEFAULT '',
  team_source TEXT NOT NULL DEFAULT '',
  settings    TEXT NOT NULL,
  first_seen  INTEGER NOT NULL,
  last_seen   INTEGER NOT NULL,
  gone_at     INTEGER,
  UNIQUE (cluster_id, object)
);

CREATE TABLE resource_changes (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id    INTEGER NOT NULL,
  cluster_id TEXT NOT NULL REFERENCES clusters(id) ON UPDATE CASCADE,
  at         INTEGER NOT NULL,
  type       TEXT NOT NULL CHECK (type IN ('added', 'removed', 'changed')),
  area       TEXT NOT NULL,
  object     TEXT NOT NULL,
  kind       TEXT NOT NULL,
  namespace  TEXT NOT NULL,
  name       TEXT NOT NULL,
  team       TEXT NOT NULL DEFAULT '',
  fields     TEXT NOT NULL
);
CREATE INDEX resource_changes_time ON resource_changes(at);
CREATE INDEX resource_changes_object ON resource_changes(cluster_id, object);
CREATE INDEX resource_changes_scan ON resource_changes(scan_id);

-- Dashboards. Every save adds a version. owner_id is 0 for the local
-- administrator of an installation without accounts.
CREATE TABLE dashboards (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  title      TEXT NOT NULL,
  owner_id   INTEGER NOT NULL,
  shared     INTEGER NOT NULL DEFAULT 0,
  version    INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE dashboard_versions (
  dashboard_id INTEGER NOT NULL REFERENCES dashboards(id) ON DELETE CASCADE,
  version      INTEGER NOT NULL,
  definition   TEXT NOT NULL,
  actor        TEXT NOT NULL,
  at           INTEGER NOT NULL,
  PRIMARY KEY (dashboard_id, version)
) WITHOUT ROWID;
CREATE TABLE favorites (
  user_id   INTEGER NOT NULL,
  dashboard TEXT NOT NULL,
  PRIMARY KEY (user_id, dashboard)
) WITHOUT ROWID;

-- A saved view is the address of a list with its filters.
CREATE TABLE saved_views (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  page       TEXT NOT NULL,
  name       TEXT NOT NULL,
  parameters TEXT NOT NULL,
  owner_id   INTEGER NOT NULL,
  shared     INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);

-- Unusual days that a person marked as expected.
CREATE TABLE expected_days (
  series TEXT NOT NULL,
  day    TEXT NOT NULL,
  actor  TEXT NOT NULL,
  at     INTEGER NOT NULL,
  PRIMARY KEY (series, day)
) WITHOUT ROWID;

-- Schedules.
CREATE TABLE schedules (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  target     TEXT NOT NULL,
  expression TEXT NOT NULL,
  timezone   TEXT NOT NULL,
  namespaces TEXT NOT NULL DEFAULT '[]',
  images     INTEGER NOT NULL DEFAULT 0,
  code       INTEGER NOT NULL DEFAULT 0,
  enabled    INTEGER NOT NULL DEFAULT 1,
  managed    INTEGER NOT NULL DEFAULT 0,
  next_run   INTEGER NOT NULL,
  failures   INTEGER NOT NULL DEFAULT 0,
  version    INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE schedule_runs (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  schedule_id INTEGER NOT NULL REFERENCES schedules(id) ON DELETE CASCADE,
  planned_at  INTEGER NOT NULL,
  started_at  INTEGER NOT NULL,
  result      TEXT NOT NULL CHECK (result IN ('ran', 'skipped', 'failed')),
  scan_id     INTEGER,
  detail      TEXT NOT NULL DEFAULT ''
);
CREATE INDEX schedule_runs_schedule ON schedule_runs(schedule_id, id);

-- Events about KubeHunt itself, such as a cluster that cannot be scanned.
CREATE TABLE system_events (
  id      INTEGER PRIMARY KEY AUTOINCREMENT,
  at      INTEGER NOT NULL,
  type    TEXT NOT NULL,
  level   TEXT NOT NULL CHECK (level IN ('info', 'warning', 'error')),
  subject TEXT NOT NULL,
  message TEXT NOT NULL
);
CREATE INDEX system_events_time ON system_events(at);

-- Access.
CREATE TABLE users (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  username      TEXT NOT NULL COLLATE NOCASE UNIQUE,
  display_name  TEXT NOT NULL DEFAULT '',
  password_hash TEXT NOT NULL DEFAULT '',
  issuer        TEXT NOT NULL DEFAULT '',
  subject       TEXT NOT NULL DEFAULT '',
  groups        TEXT NOT NULL DEFAULT '[]',
  disabled      INTEGER NOT NULL DEFAULT 0,
  created_at    INTEGER NOT NULL,
  last_login    INTEGER,
  version       INTEGER NOT NULL DEFAULT 1
);
CREATE UNIQUE INDEX users_identity ON users(issuer, subject) WHERE issuer <> '';

CREATE TABLE teams (
  id   INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL COLLATE NOCASE UNIQUE
);
CREATE TABLE team_members (
  team_id INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  PRIMARY KEY (team_id, user_id)
) WITHOUT ROWID;

-- user_id is set for a person. group_name is set for a group from the identity
-- provider. Empty scopes mean every namespace and team.
CREATE TABLE role_bindings (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id    INTEGER REFERENCES users(id) ON DELETE CASCADE,
  group_name TEXT NOT NULL DEFAULT '',
  role       TEXT NOT NULL CHECK (role IN ('viewer', 'analyst', 'admin')),
  namespaces TEXT NOT NULL DEFAULT '[]',
  teams      TEXT NOT NULL DEFAULT '[]',
  CHECK ((user_id IS NULL) <> (group_name = ''))
);
CREATE INDEX role_bindings_user ON role_bindings(user_id);

CREATE TABLE sessions (
  hash       BLOB PRIMARY KEY,
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf       TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  last_seen  INTEGER NOT NULL,
  address    TEXT NOT NULL,
  agent      TEXT NOT NULL
) WITHOUT ROWID;
CREATE INDEX sessions_user ON sessions(user_id);

CREATE TABLE api_keys (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  hash       BLOB NOT NULL UNIQUE,
  prefix     TEXT NOT NULL,
  name       TEXT NOT NULL,
  user_id    INTEGER REFERENCES users(id) ON DELETE CASCADE,
  scopes     TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  last_used  INTEGER,
  revoked_at INTEGER
);

CREATE TABLE idempotency_keys (
  api_key_id   INTEGER NOT NULL,
  key          TEXT NOT NULL,
  fingerprint  BLOB NOT NULL,
  status       INTEGER NOT NULL,
  content_type TEXT NOT NULL,
  body         BLOB NOT NULL,
  created_at   INTEGER NOT NULL,
  PRIMARY KEY (api_key_id, key)
) WITHOUT ROWID;

-- Audit. Every row carries the hash of the row before it.
CREATE TABLE audit_events (
  seq         INTEGER PRIMARY KEY,
  at          INTEGER NOT NULL,
  actor_type  TEXT NOT NULL,
  actor_id    TEXT NOT NULL,
  actor       TEXT NOT NULL,
  action      TEXT NOT NULL,
  entity_type TEXT NOT NULL,
  entity_id   TEXT NOT NULL,
  outcome     TEXT NOT NULL CHECK (outcome IN ('success', 'failure', 'denied')),
  address     TEXT NOT NULL,
  request_id  TEXT NOT NULL,
  changes     TEXT NOT NULL,
  previous    TEXT NOT NULL,
  hash        TEXT NOT NULL
);
CREATE INDEX audit_events_time ON audit_events(at);
CREATE INDEX audit_events_entity ON audit_events(entity_type, entity_id, seq);

CREATE TABLE settings (
  key        TEXT PRIMARY KEY,
  value      TEXT NOT NULL,
  updated_at INTEGER NOT NULL
) WITHOUT ROWID;
