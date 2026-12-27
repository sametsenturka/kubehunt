-- Work on findings. A scan decides the state of a finding, and people and
-- automation rules decide the columns below.
ALTER TABLE findings ADD COLUMN status TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'investigating', 'fixing', 'waiting', 'done'));
ALTER TABLE findings ADD COLUMN disposition TEXT NOT NULL DEFAULT 'undetermined';
ALTER TABLE findings ADD COLUMN assignee TEXT NOT NULL DEFAULT '' COLLATE NOCASE;
ALTER TABLE findings ADD COLUMN assigned_team TEXT NOT NULL DEFAULT '' COLLATE NOCASE;
-- Empty means that the severity of the rule applies. That one never changes here.
ALTER TABLE findings ADD COLUMN working_severity TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN inbox INTEGER NOT NULL DEFAULT 0 CHECK (inbox IN (-1, 0, 1));
-- Someone marked the finding as done, and a later scan still found it.
ALTER TABLE findings ADD COLUMN not_fixed INTEGER NOT NULL DEFAULT 0;

ALTER TABLE findings ADD COLUMN muted INTEGER NOT NULL DEFAULT 0;
ALTER TABLE findings ADD COLUMN mute_reason TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN mute_note TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN muted_at INTEGER;
ALTER TABLE findings ADD COLUMN mute_until INTEGER;

-- The clock of the remediation target. due_at is NULL while the clock stands
-- still, and due_left then holds the remaining milliseconds. paused is the time
-- that the finding was muted since it opened.
ALTER TABLE findings ADD COLUMN fix_at INTEGER;
ALTER TABLE findings ADD COLUMN due_at INTEGER;
ALTER TABLE findings ADD COLUMN due_state TEXT NOT NULL DEFAULT 'none' CHECK (due_state IN ('none', 'waiting', 'paused', 'on_time', 'soon', 'late'));
ALTER TABLE findings ADD COLUMN soon_at INTEGER;
ALTER TABLE findings ADD COLUMN due_left INTEGER NOT NULL DEFAULT 0;
ALTER TABLE findings ADD COLUMN paused INTEGER NOT NULL DEFAULT 0;
UPDATE findings SET fix_at = first_seen WHERE fix_available = 1;
CREATE INDEX findings_due ON findings(due_state, due_at);
CREATE INDEX findings_muted ON findings(mute_until) WHERE muted = 1;

-- The due date that applied to each period, so that a later change of the
-- policy does not rewrite the past.
ALTER TABLE finding_periods ADD COLUMN due_at INTEGER;

-- Who decided a column. rule_id is NULL for a person, and a person always wins.
CREATE TABLE finding_decisions (
  finding_id   TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  field        TEXT NOT NULL,
  rule_id      INTEGER,
  rule_version INTEGER NOT NULL DEFAULT 0,
  actor        TEXT NOT NULL,
  at           INTEGER NOT NULL,
  value        TEXT NOT NULL,
  PRIMARY KEY (finding_id, field)
) WITHOUT ROWID;
CREATE INDEX finding_decisions_rule ON finding_decisions(rule_id, field);

CREATE TABLE finding_tags (
  finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  tag        TEXT NOT NULL COLLATE NOCASE,
  actor      TEXT NOT NULL,
  rule_id    INTEGER,
  PRIMARY KEY (finding_id, tag)
) WITHOUT ROWID;
CREATE INDEX finding_tags_tag ON finding_tags(tag);

CREATE TABLE finding_notes (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  actor      TEXT NOT NULL,
  at         INTEGER NOT NULL,
  text       TEXT NOT NULL
);
CREATE INDEX finding_notes_finding ON finding_notes(finding_id, id);

-- What each change replaced, for the ten minutes in which it can be undone.
CREATE TABLE triage_changes (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  at        INTEGER NOT NULL,
  user_id   INTEGER NOT NULL,
  actor     TEXT NOT NULL,
  count     INTEGER NOT NULL,
  before    BLOB NOT NULL,
  undone_at INTEGER
);

-- Automation rules. Rules of one kind run by position.
CREATE TABLE automation_rules (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  kind       TEXT NOT NULL CHECK (kind IN ('severity', 'tag', 'assign', 'due', 'mute', 'inbox')),
  position   INTEGER NOT NULL,
  name       TEXT NOT NULL,
  query      TEXT NOT NULL,
  action     TEXT NOT NULL,
  enabled    INTEGER NOT NULL DEFAULT 1,
  version    INTEGER NOT NULL DEFAULT 1,
  problem    TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  affected   INTEGER NOT NULL DEFAULT 0,
  matched_at INTEGER
);
CREATE TABLE automation_versions (
  rule_id INTEGER NOT NULL REFERENCES automation_rules(id) ON DELETE CASCADE,
  version INTEGER NOT NULL,
  name    TEXT NOT NULL,
  query   TEXT NOT NULL,
  action  TEXT NOT NULL,
  enabled INTEGER NOT NULL,
  actor   TEXT NOT NULL,
  at      INTEGER NOT NULL,
  PRIMARY KEY (rule_id, version)
) WITHOUT ROWID;

-- Goals for the share of findings that are fixed on time.
CREATE TABLE goals (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  name       TEXT NOT NULL,
  query      TEXT NOT NULL,
  goal       REAL NOT NULL,
  days       INTEGER NOT NULL CHECK (days IN (7, 30, 90)),
  version    INTEGER NOT NULL DEFAULT 1,
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
