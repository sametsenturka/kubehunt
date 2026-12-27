-- A report repeats a list of findings or a dashboard as a file. It is made with
-- the permission that its owner has at that moment. owner_id is 0 while the
-- console runs without accounts.
CREATE TABLE reports (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  name       TEXT NOT NULL,
  source     TEXT NOT NULL CHECK (source IN ('findings', 'dashboard')),
  dashboard  TEXT NOT NULL DEFAULT '',
  query      TEXT NOT NULL DEFAULT '',
  format     TEXT NOT NULL,
  paper      TEXT NOT NULL DEFAULT 'A4',
  expression TEXT NOT NULL,
  timezone   TEXT NOT NULL,
  owner_id   INTEGER NOT NULL,
  owner      TEXT NOT NULL,
  channel_id INTEGER REFERENCES channels(id) ON DELETE SET NULL,
  recipients TEXT NOT NULL DEFAULT '[]',
  enabled    INTEGER NOT NULL DEFAULT 1,
  -- problem says why KubeHunt itself stopped the report.
  problem    TEXT NOT NULL DEFAULT '',
  next_run   INTEGER NOT NULL,
  -- failures counts the tries of the current run that made no file.
  failures   INTEGER NOT NULL DEFAULT 0,
  version    INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

-- file is a name in the directory of reports, and empty if nothing was made.
CREATE TABLE report_files (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  report_id  INTEGER REFERENCES reports(id) ON DELETE SET NULL,
  name       TEXT NOT NULL,
  file       TEXT NOT NULL DEFAULT '',
  format     TEXT NOT NULL,
  planned_at INTEGER,
  created_at INTEGER NOT NULL,
  size       INTEGER NOT NULL DEFAULT 0,
  row_count  INTEGER NOT NULL DEFAULT 0,
  total      INTEGER NOT NULL DEFAULT 0,
  sha256     TEXT NOT NULL DEFAULT '',
  problem    TEXT NOT NULL DEFAULT '',
  owner_id   INTEGER NOT NULL
);
CREATE INDEX report_files_report ON report_files(report_id, id);
CREATE INDEX report_files_created ON report_files(created_at);
