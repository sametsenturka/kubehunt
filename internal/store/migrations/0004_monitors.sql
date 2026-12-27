-- A channel is a place that gets notifications. Its config names where a secret
-- is stored, and never holds the secret itself.
CREATE TABLE channels (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  name       TEXT NOT NULL UNIQUE COLLATE NOCASE,
  kind       TEXT NOT NULL,
  config     TEXT NOT NULL,
  enabled    INTEGER NOT NULL DEFAULT 1,
  version    INTEGER NOT NULL DEFAULT 1,
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE monitors (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  -- key names the monitor to other systems. It stays when the name changes.
  key          TEXT NOT NULL UNIQUE,
  name         TEXT NOT NULL,
  kind         TEXT NOT NULL,
  query        TEXT NOT NULL DEFAULT '',
  config       TEXT NOT NULL,
  message      TEXT NOT NULL DEFAULT '',
  owner        TEXT NOT NULL DEFAULT '' COLLATE NOCASE,
  enabled      INTEGER NOT NULL DEFAULT 1,
  version      INTEGER NOT NULL DEFAULT 1,
  muted_at     INTEGER,
  muted_by     TEXT NOT NULL DEFAULT '',
  state        TEXT NOT NULL DEFAULT '' CHECK (state IN ('', 'normal', 'warning', 'alarm', 'no_data')),
  state_since  INTEGER,
  value        REAL,
  summary      TEXT NOT NULL DEFAULT '',
  -- told is the state that the channels know, which is older than state while
  -- notifications are held back.
  told         TEXT NOT NULL DEFAULT '',
  told_at      INTEGER,
  progress     TEXT NOT NULL DEFAULT '{}',
  checked_at   INTEGER,
  created_by   TEXT NOT NULL,
  created_at   INTEGER NOT NULL,
  updated_at   INTEGER NOT NULL
);

CREATE TABLE monitor_channels (
  monitor_id INTEGER NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
  channel_id INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
  PRIMARY KEY (monitor_id, channel_id)
) WITHOUT ROWID;

CREATE TABLE monitor_states (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  monitor_id INTEGER NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
  at         INTEGER NOT NULL,
  state      TEXT NOT NULL,
  value      REAL,
  summary    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX monitor_states_monitor ON monitor_states(monitor_id, id);

-- One row for each channel. The queue survives a restart.
CREATE TABLE notifications (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  -- event is the same for every attempt and every channel.
  event      TEXT NOT NULL,
  monitor_id INTEGER REFERENCES monitors(id) ON DELETE CASCADE,
  channel_id INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
  kind       TEXT NOT NULL,
  message    TEXT NOT NULL,
  status     TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'sent', 'undeliverable')),
  attempts   INTEGER NOT NULL DEFAULT 0,
  next_at    INTEGER NOT NULL,
  problem    TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  ended_at   INTEGER,
  UNIQUE (event, channel_id)
);
CREATE INDEX notifications_queue ON notifications(next_at) WHERE status = 'queued';
CREATE INDEX notifications_monitor ON notifications(monitor_id, id);

CREATE TABLE downtimes (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  name       TEXT NOT NULL,
  scope      TEXT NOT NULL CHECK (scope IN ('all', 'monitor', 'cluster', 'namespace', 'team')),
  target     TEXT NOT NULL DEFAULT '',
  starts_at  INTEGER NOT NULL,
  ends_at    INTEGER NOT NULL CHECK (ends_at > starts_at),
  repeat     TEXT NOT NULL DEFAULT '' CHECK (repeat IN ('', 'daily', 'weekly')),
  until      INTEGER,
  timezone   TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE INDEX finding_events_scan ON finding_events(scan_id) WHERE type IN ('opened', 'reopened');
