-- The catalog knows every asset, what surrounds it, and who owns it. The
-- declared columns repeat what the labels of an object say, so that another
-- ownership table or a decision applies at once, without a new scan.
ALTER TABLE entities ADD COLUMN team_source TEXT NOT NULL DEFAULT 'none';
ALTER TABLE entities ADD COLUMN declared_team TEXT NOT NULL DEFAULT '';
ALTER TABLE entities ADD COLUMN declared_environment TEXT NOT NULL DEFAULT '';
ALTER TABLE entities ADD COLUMN declared_criticality TEXT NOT NULL DEFAULT '';
ALTER TABLE entities ADD COLUMN environment TEXT NOT NULL DEFAULT '';
ALTER TABLE entities ADD COLUMN environment_source TEXT NOT NULL DEFAULT 'none';
ALTER TABLE entities ADD COLUMN criticality TEXT NOT NULL DEFAULT '';
ALTER TABLE entities ADD COLUMN criticality_source TEXT NOT NULL DEFAULT 'none';
ALTER TABLE entities ADD COLUMN owner TEXT NOT NULL DEFAULT '';
ALTER TABLE entities ADD COLUMN owner_note TEXT NOT NULL DEFAULT '';
ALTER TABLE entities ADD COLUMN owner_actor TEXT NOT NULL DEFAULT '';
ALTER TABLE entities ADD COLUMN owned_at INTEGER;
ALTER TABLE entities ADD COLUMN uid TEXT NOT NULL DEFAULT '';
ALTER TABLE entities ADD COLUMN recreated_at INTEGER;
ALTER TABLE entities ADD COLUMN labels TEXT NOT NULL DEFAULT '{}';
ALTER TABLE entities ADD COLUMN annotations TEXT NOT NULL DEFAULT '{}';

ALTER TABLE resources ADD COLUMN declared_team TEXT NOT NULL DEFAULT '';
ALTER TABLE resources ADD COLUMN uid TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN declared_team TEXT NOT NULL DEFAULT '';

-- Until the next scan, the known teams stand for the labels.
UPDATE resources SET declared_team = team WHERE team_source = 'workload label' OR kind = 'Namespace';
UPDATE findings SET declared_team = team;
UPDATE entities SET declared_team = team, team_source = CASE team WHEN '' THEN 'none' ELSE 'workload label' END WHERE kind <> 'Image';
UPDATE entities SET declared_team = r.declared_team, team_source = r.team_source FROM resources r WHERE r.cluster_id = entities.cluster_id AND r.object = entities.object;
UPDATE entities SET team_source = 'its workload' WHERE kind = 'Image' AND team <> '';
UPDATE entities SET criticality = 'critical', criticality_source = 'workload label', declared_criticality = 'critical' WHERE labeled = 1;

-- An object can also be created again under its old name.
CREATE TABLE changes_with_recreation (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id    INTEGER NOT NULL,
  cluster_id TEXT NOT NULL REFERENCES clusters(id) ON UPDATE CASCADE,
  at         INTEGER NOT NULL,
  type       TEXT NOT NULL CHECK (type IN ('added', 'removed', 'changed', 'recreated')),
  area       TEXT NOT NULL,
  object     TEXT NOT NULL,
  kind       TEXT NOT NULL,
  namespace  TEXT NOT NULL,
  name       TEXT NOT NULL,
  team       TEXT NOT NULL DEFAULT '',
  fields     TEXT NOT NULL
);
INSERT INTO changes_with_recreation SELECT id, scan_id, cluster_id, at, type, area, object, kind, namespace, name, team, fields FROM resource_changes;
DROP TABLE resource_changes;
ALTER TABLE changes_with_recreation RENAME TO resource_changes;
CREATE INDEX resource_changes_time ON resource_changes(at);
CREATE INDEX resource_changes_object ON resource_changes(cluster_id, object);
CREATE INDEX resource_changes_scan ON resource_changes(scan_id);

CREATE TABLE entity_relations (
  from_id INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
  type    TEXT NOT NULL,
  to_id   INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
  detail  TEXT NOT NULL,
  PRIMARY KEY (from_id, type, to_id)
) WITHOUT ROWID;
CREATE INDEX entity_relations_to ON entity_relations(to_id);

-- One table is active. A draft waits for its confirmation, and the replaced
-- ones stay for a while, so that an old one can come back.
CREATE TABLE ownership_tables (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  name       TEXT NOT NULL,
  status     TEXT NOT NULL CHECK (status IN ('draft', 'active', 'replaced')),
  content    BLOB NOT NULL,
  rows       INTEGER NOT NULL,
  actor      TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  applied_at INTEGER
);
CREATE UNIQUE INDEX ownership_tables_active ON ownership_tables(status) WHERE status = 'active';

ALTER TABLE scans ADD COLUMN assets INTEGER;
ALTER TABLE scans ADD COLUMN unowned INTEGER;
