-- What the audit log of the Kubernetes API server says. KubeHunt keeps no event
-- as it was: only counts for each hour, and the events behind a signal.
CREATE TABLE audit_logs (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  cluster_id TEXT NOT NULL UNIQUE REFERENCES clusters(id) ON UPDATE CASCADE ON DELETE CASCADE,
  first_at   INTEGER NOT NULL,
  last_at    INTEGER NOT NULL,
  -- When KubeHunt last got something, whatever its time was.
  heard_at   INTEGER NOT NULL,
  accepted   INTEGER NOT NULL DEFAULT 0,
  -- Events that KubeHunt could not judge: too many at once, too old, or broken.
  refused    INTEGER NOT NULL DEFAULT 0,
  outdated   INTEGER NOT NULL DEFAULT 0,
  broken     INTEGER NOT NULL DEFAULT 0,
  -- Which rules lack a part of the events, because of the audit policy.
  blind      TEXT NOT NULL DEFAULT '[]',
  -- Where the reader of a file stopped.
  place      TEXT NOT NULL DEFAULT '{}',
  silent     INTEGER NOT NULL DEFAULT 0
);

-- The events of the last day, so that none counts twice.
CREATE TABLE audit_seen (
  log_id INTEGER NOT NULL REFERENCES audit_logs(id) ON DELETE CASCADE,
  id     BLOB NOT NULL,
  at     INTEGER NOT NULL,
  PRIMARY KEY (log_id, id)
) WITHOUT ROWID;
CREATE INDEX audit_seen_at ON audit_seen(at);

CREATE TABLE audit_hours (
  log_id    INTEGER NOT NULL REFERENCES audit_logs(id) ON DELETE CASCADE,
  hour      INTEGER NOT NULL,
  identity  TEXT NOT NULL,
  verb      TEXT NOT NULL,
  resource  TEXT NOT NULL,
  namespace TEXT NOT NULL,
  outcome   TEXT NOT NULL,
  count     INTEGER NOT NULL,
  PRIMARY KEY (log_id, identity, hour, verb, resource, namespace, outcome)
) WITHOUT ROWID;
CREATE INDEX audit_hours_hour ON audit_hours(hour);

-- What a rule for new values has seen, and what a rule with a limit counts.
CREATE TABLE audit_values (
  log_id   INTEGER NOT NULL REFERENCES audit_logs(id) ON DELETE CASCADE,
  rule     TEXT NOT NULL,
  value    TEXT NOT NULL,
  first_at INTEGER NOT NULL,
  last_at  INTEGER NOT NULL,
  PRIMARY KEY (log_id, rule, value)
) WITHOUT ROWID;
CREATE TABLE audit_windows (
  log_id   INTEGER NOT NULL REFERENCES audit_logs(id) ON DELETE CASCADE,
  rule     TEXT NOT NULL,
  identity TEXT NOT NULL,
  marks    TEXT NOT NULL,
  last_at  INTEGER NOT NULL,
  PRIMARY KEY (log_id, rule, identity)
) WITHOUT ROWID;

CREATE TABLE signals (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  cluster_id TEXT NOT NULL REFERENCES clusters(id) ON UPDATE CASCADE ON DELETE CASCADE,
  rule       TEXT NOT NULL,
  title      TEXT NOT NULL,
  severity   TEXT NOT NULL,
  severity_rank INTEGER NOT NULL,
  identity   TEXT NOT NULL,
  address    TEXT NOT NULL DEFAULT '',
  detail     TEXT NOT NULL DEFAULT '',
  first_at   INTEGER NOT NULL,
  last_at    INTEGER NOT NULL,
  count      INTEGER NOT NULL,
  -- The assets that the signal is about, by their objects.
  objects    TEXT NOT NULL DEFAULT '[]',
  status     TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'review', 'closed')),
  reason     TEXT NOT NULL DEFAULT '',
  note       TEXT NOT NULL DEFAULT '',
  decided_by TEXT NOT NULL DEFAULT '',
  decided_at INTEGER,
  version    INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL
);
CREATE INDEX signals_group ON signals(cluster_id, rule, identity, first_at);
CREATE INDEX signals_last ON signals(last_at);

CREATE TABLE signal_events (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  signal_id INTEGER NOT NULL REFERENCES signals(id) ON DELETE CASCADE,
  at        INTEGER NOT NULL,
  event     TEXT NOT NULL
);
CREATE INDEX signal_events_signal ON signal_events(signal_id, at);

-- What happened to signals, in order, for the systems that get them.
CREATE TABLE signal_changes (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  signal_id INTEGER NOT NULL REFERENCES signals(id) ON DELETE CASCADE,
  type      TEXT NOT NULL,
  at        INTEGER NOT NULL,
  actor     TEXT NOT NULL DEFAULT ''
);

-- Identities whose work is normal. KubeHunt comes with some, and people can
-- change or remove them like their own.
CREATE TABLE signal_exceptions (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  name       TEXT NOT NULL,
  identities TEXT NOT NULL,
  rules      TEXT NOT NULL DEFAULT '[]',
  enabled    INTEGER NOT NULL DEFAULT 1,
  builtin    INTEGER NOT NULL DEFAULT 0,
  version    INTEGER NOT NULL DEFAULT 1,
  author     TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);
INSERT INTO signal_exceptions (name, identities, rules, builtin, author, updated_at) VALUES
  ('The control plane', '["system:apiserver","system:kube-controller-manager","system:kube-scheduler"]', '[]', 1, 'KubeHunt', 0),
  ('The controllers of Kubernetes', '["system:serviceaccount:kube-system:replicaset-controller","system:serviceaccount:kube-system:deployment-controller","system:serviceaccount:kube-system:daemon-set-controller","system:serviceaccount:kube-system:statefulset-controller","system:serviceaccount:kube-system:job-controller","system:serviceaccount:kube-system:cronjob-controller","system:serviceaccount:kube-system:replication-controller","system:serviceaccount:kube-system:generic-garbage-collector","system:serviceaccount:kube-system:namespace-controller","system:serviceaccount:kube-system:clusterrole-aggregation-controller","system:serviceaccount:kube-system:persistent-volume-binder","system:serviceaccount:kube-system:legacy-service-account-token-cleaner"]', '[]', 1, 'KubeHunt', 0),
  ('Kubelets, which read the Secrets and ask for the tokens of their own pods', '["system:node:*"]', '["KDET-003","KDET-004","KDET-006"]', 1, 'KubeHunt', 0),
  ('The control plane of k3s', '["system:k3s-supervisor","system:k3s-controller","k3s-cloud-controller-manager"]', '[]', 1, 'KubeHunt', 0),
  ('The control plane of managed clusters on EKS, AKS, and GKE', '["eks:*","aksService","system:addon-manager","system:gcp-controller-manager","system:gke-*"]', '[]', 1, 'KubeHunt', 0);

-- Whether a signal that nobody closed is about the same identity or workload.
ALTER TABLE findings ADD COLUMN signaled INTEGER NOT NULL DEFAULT 0;
-- The place of a connection in signal_changes.
ALTER TABLE connections ADD COLUMN signal_position INTEGER NOT NULL DEFAULT 0;
