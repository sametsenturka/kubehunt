-- Systems outside KubeHunt that get changes of findings (SIEM) or tickets. A
-- connection is its own place in the queue: position is the last event that it
-- handled, and moves only after the target accepted the events up to it.
CREATE TABLE connections (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  name           TEXT NOT NULL UNIQUE COLLATE NOCASE,
  kind           TEXT NOT NULL,
  config         TEXT NOT NULL,
  query          TEXT NOT NULL DEFAULT '',
  enabled        INTEGER NOT NULL DEFAULT 0,
  version        INTEGER NOT NULL DEFAULT 1,
  position       INTEGER NOT NULL DEFAULT 0,
  -- The complete list after each scan: the last scan that is done, the one that
  -- is being sent, and the last finding of it that arrived.
  scan_done      INTEGER NOT NULL DEFAULT 0,
  scan_now       INTEGER NOT NULL DEFAULT 0,
  scan_position  TEXT NOT NULL DEFAULT '',
  attempts       INTEGER NOT NULL DEFAULT 0,
  next_at        INTEGER NOT NULL DEFAULT 0,
  problem        TEXT NOT NULL DEFAULT '',
  stopped        INTEGER NOT NULL DEFAULT 0,
  delivered_at   INTEGER,
  created_by     TEXT NOT NULL,
  created_at     INTEGER NOT NULL,
  updated_at     INTEGER NOT NULL
);

CREATE TABLE connection_days (
  connection_id INTEGER NOT NULL REFERENCES connections(id) ON DELETE CASCADE,
  day           INTEGER NOT NULL,
  sent          INTEGER NOT NULL DEFAULT 0,
  failed        INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (connection_id, day)
) WITHOUT ROWID;

-- A ticket is for one finding, or for everything with the same root cause. The
-- key and the unique finding below make a second ticket impossible.
CREATE TABLE tickets (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  connection_id INTEGER NOT NULL REFERENCES connections(id) ON DELETE CASCADE,
  key           TEXT NOT NULL,
  title         TEXT NOT NULL,
  state         TEXT NOT NULL DEFAULT 'waiting' CHECK (state IN ('waiting', 'open', 'done', 'gone')),
  ref           TEXT NOT NULL DEFAULT '',
  url           TEXT NOT NULL DEFAULT '',
  remote        TEXT NOT NULL DEFAULT '',
  -- What the last comment in the ticket says: that its findings are open, or
  -- that they are resolved.
  told          TEXT NOT NULL DEFAULT 'open' CHECK (told IN ('open', 'resolved')),
  by_hand       INTEGER NOT NULL DEFAULT 0,
  opened_by     TEXT NOT NULL,
  attempts      INTEGER NOT NULL DEFAULT 0,
  next_at       INTEGER NOT NULL DEFAULT 0,
  problem       TEXT NOT NULL DEFAULT '',
  stopped       INTEGER NOT NULL DEFAULT 0,
  created_at    INTEGER NOT NULL,
  opened_at     INTEGER,
  synced_at     INTEGER,
  UNIQUE (connection_id, key)
);

CREATE TABLE ticket_findings (
  connection_id INTEGER NOT NULL REFERENCES connections(id) ON DELETE CASCADE,
  finding_id    TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  ticket_id     INTEGER NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
  PRIMARY KEY (connection_id, finding_id)
) WITHOUT ROWID;
CREATE INDEX ticket_findings_ticket ON ticket_findings(ticket_id);
CREATE INDEX ticket_findings_finding ON ticket_findings(finding_id);
