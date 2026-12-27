-- What each scan says about each rule, so that a framework can be read for any
-- day, also after its controls were mapped in another way.
ALTER TABLE scans ADD COLUMN kubernetes TEXT NOT NULL DEFAULT '';

CREATE TABLE scan_checks (
  scan_id  INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  rule     TEXT NOT NULL,
  severity TEXT NOT NULL,
  status   TEXT NOT NULL,
  reason   TEXT NOT NULL,
  checked  INTEGER NOT NULL,
  failed   INTEGER NOT NULL,
  excepted INTEGER NOT NULL,
  PRIMARY KEY (scan_id, rule)
) WITHOUT ROWID;

-- Frameworks that administrators added. The others are part of the program.
CREATE TABLE frameworks (
  id         TEXT PRIMARY KEY,
  definition BLOB NOT NULL,
  author     TEXT NOT NULL,
  version    INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
