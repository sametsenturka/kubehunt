-- What a language model answered to a person. Only that person sees it. user_id is
-- 0 while the console runs without accounts.
CREATE TABLE investigations (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id    INTEGER NOT NULL,
  cluster_id TEXT NOT NULL REFERENCES clusters(id) ON UPDATE CASCADE ON DELETE CASCADE,
  -- subject is a finding or an asset, such as finding:4f2a or asset:12.
  subject    TEXT NOT NULL,
  title      TEXT NOT NULL,
  question   TEXT NOT NULL,
  endpoint   TEXT NOT NULL,
  model      TEXT NOT NULL,
  status     TEXT NOT NULL,
  problem    TEXT NOT NULL DEFAULT '',
  steps      TEXT NOT NULL DEFAULT '[]',
  answer     TEXT NOT NULL DEFAULT '{}',
  tokens     INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  ended_at   INTEGER
);
CREATE INDEX investigations_user ON investigations(user_id, id);
CREATE TRIGGER investigations_of_a_deleted_user AFTER DELETE ON users BEGIN
  DELETE FROM investigations WHERE user_id = OLD.id;
END;
