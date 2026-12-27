-- The rules that an organization writes. Every save adds a version that never
-- changes. Scans run the active version, so a rule that is being edited keeps
-- working as before until someone publishes the new version.
CREATE TABLE custom_rules (
  id         TEXT PRIMARY KEY CHECK (id LIKE 'ORG-%'),
  state      TEXT NOT NULL DEFAULT 'draft' CHECK (state IN ('draft', 'monitoring', 'on', 'off')),
  latest     INTEGER NOT NULL,
  active     INTEGER,
  revision   INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  CHECK (state = 'draft' OR active IS NOT NULL)
);

CREATE TABLE custom_rule_versions (
  rule_id    TEXT NOT NULL REFERENCES custom_rules(id) ON DELETE CASCADE,
  number     INTEGER NOT NULL,
  digest     TEXT NOT NULL,
  definition TEXT NOT NULL,
  note       TEXT NOT NULL DEFAULT '',
  actor      TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (rule_id, number)
) WITHOUT ROWID;

-- What the last scan of each cluster says about a rule.
CREATE TABLE custom_rule_results (
  rule_id      TEXT NOT NULL REFERENCES custom_rules(id) ON DELETE CASCADE,
  cluster_id   TEXT NOT NULL REFERENCES clusters(id) ON UPDATE CASCADE,
  scan_id      INTEGER NOT NULL,
  version      INTEGER NOT NULL,
  monitored    INTEGER NOT NULL,
  status       TEXT NOT NULL,
  reason       TEXT NOT NULL,
  checked      INTEGER NOT NULL,
  failed       INTEGER NOT NULL,
  not_assessed INTEGER NOT NULL,
  examples     TEXT NOT NULL,
  at           INTEGER NOT NULL,
  PRIMARY KEY (rule_id, cluster_id)
) WITHOUT ROWID;
