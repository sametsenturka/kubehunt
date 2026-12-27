-- An entity is something that findings add up on: a workload, an identity, a
-- namespace, an image, or a node.
CREATE TABLE entities (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  cluster_id     TEXT NOT NULL REFERENCES clusters(id) ON UPDATE CASCADE,
  object         TEXT NOT NULL,
  kind           TEXT NOT NULL,
  namespace      TEXT NOT NULL,
  name           TEXT NOT NULL,
  team           TEXT NOT NULL DEFAULT '',
  exposed        INTEGER NOT NULL DEFAULT 0,
  reachable      INTEGER,
  -- Reasons to think that the organization depends on the entity.
  signals        TEXT NOT NULL DEFAULT '[]',
  -- What the last scan could not check about the entity.
  missing        TEXT NOT NULL DEFAULT '[]',
  -- A label in the cluster and a decision of a person both mark an entity.
  labeled        INTEGER NOT NULL DEFAULT 0,
  mark           TEXT NOT NULL DEFAULT '' CHECK (mark IN ('', 'critical', 'rejected')),
  mark_note      TEXT NOT NULL DEFAULT '',
  mark_actor     TEXT NOT NULL DEFAULT '',
  marked_at      INTEGER,
  version        INTEGER NOT NULL DEFAULT 1,
  first_seen     INTEGER NOT NULL,
  last_seen      INTEGER NOT NULL,
  gone_at        INTEGER,
  UNIQUE (cluster_id, object)
);

CREATE TABLE entity_findings (
  finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  entity_id  INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
  PRIMARY KEY (finding_id, entity_id)
) WITHOUT ROWID;
CREATE INDEX entity_findings_entity ON entity_findings(entity_id);

-- The score at the end of a day. A day without a row has the score of the day
-- before it.
CREATE TABLE entity_scores (
  entity_id INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
  day       INTEGER NOT NULL,
  score     INTEGER NOT NULL,
  partial   INTEGER NOT NULL,
  model     TEXT NOT NULL,
  PRIMARY KEY (entity_id, day)
) WITHOUT ROWID;

ALTER TABLE findings ADD COLUMN critical_asset INTEGER NOT NULL DEFAULT 0;
