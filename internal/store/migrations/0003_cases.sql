-- Cases join findings that people solve together.
CREATE TABLE cases (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  title       TEXT NOT NULL,
  summary     TEXT NOT NULL DEFAULT '',
  priority    TEXT NOT NULL CHECK (priority IN ('P1', 'P2', 'P3', 'P4', 'P5')),
  status      TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'in_progress', 'waiting', 'closed')),
  resolution  TEXT NOT NULL DEFAULT '',
  explanation TEXT NOT NULL DEFAULT '',
  owner       TEXT NOT NULL DEFAULT '' COLLATE NOCASE,
  team        TEXT NOT NULL DEFAULT '' COLLATE NOCASE,
  due_at      INTEGER,
  version     INTEGER NOT NULL DEFAULT 1,
  created_by  TEXT NOT NULL COLLATE NOCASE,
  created_at  INTEGER NOT NULL,
  updated_at  INTEGER NOT NULL,
  closed_at   INTEGER,
  CHECK ((status = 'closed') = (closed_at IS NOT NULL))
);
CREATE INDEX cases_status ON cases(status, id);

CREATE TABLE case_watchers (
  case_id  INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  username TEXT NOT NULL COLLATE NOCASE,
  PRIMARY KEY (case_id, username)
) WITHOUT ROWID;

CREATE TABLE case_findings (
  case_id    INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  PRIMARY KEY (case_id, finding_id)
) WITHOUT ROWID;
CREATE INDEX case_findings_finding ON case_findings(finding_id);

CREATE TABLE case_assets (
  case_id    INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  cluster_id TEXT NOT NULL REFERENCES clusters(id) ON DELETE CASCADE ON UPDATE CASCADE,
  object     TEXT NOT NULL,
  PRIMARY KEY (case_id, cluster_id, object)
) WITHOUT ROWID;

-- Nothing changes or deletes a row of the timeline.
CREATE TABLE case_events (
  id      INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  at      INTEGER NOT NULL,
  actor   TEXT NOT NULL,
  type    TEXT NOT NULL,
  before  TEXT NOT NULL DEFAULT '',
  after   TEXT NOT NULL DEFAULT ''
);
CREATE INDEX case_events_case ON case_events(case_id, id);
CREATE TRIGGER case_events_stay BEFORE UPDATE ON case_events BEGIN SELECT RAISE(ABORT, 'the timeline of a case cannot change'); END;

-- Every text of a note stays. The one with the highest version is in force.
CREATE TABLE case_notes (
  case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  note    INTEGER NOT NULL,
  version INTEGER NOT NULL,
  actor   TEXT NOT NULL,
  at      INTEGER NOT NULL,
  text    TEXT NOT NULL,
  PRIMARY KEY (case_id, note, version)
) WITHOUT ROWID;

CREATE TABLE case_tasks (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id    INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  phase      TEXT NOT NULL DEFAULT '',
  title      TEXT NOT NULL,
  needs_note INTEGER NOT NULL DEFAULT 0,
  status     TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'in_progress', 'done')),
  owner      TEXT NOT NULL DEFAULT '' COLLATE NOCASE,
  note       TEXT NOT NULL DEFAULT '',
  version    INTEGER NOT NULL DEFAULT 1,
  done_by    TEXT NOT NULL DEFAULT '',
  done_at    INTEGER
);
CREATE INDEX case_tasks_case ON case_tasks(case_id, id);

-- A plan is a template. A case gets its own copy of the tasks.
CREATE TABLE plans (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  name        TEXT NOT NULL UNIQUE COLLATE NOCASE,
  description TEXT NOT NULL DEFAULT '',
  tasks       TEXT NOT NULL,
  version     INTEGER NOT NULL DEFAULT 1,
  updated_by  TEXT NOT NULL DEFAULT 'KubeHunt',
  updated_at  INTEGER
);
INSERT INTO plans (name, description, tasks) VALUES
('Exposed privileged workload', 'A workload that is reachable from outside and can take over its node.', '[
  {"phase":"Verify","title":"Check from outside the cluster that the route really answers","needs_note":true},
  {"phase":"Verify","title":"Find out what the privileged container is for"},
  {"phase":"Contain","title":"Close the route, or limit it to known addresses with a network policy"},
  {"phase":"Contain","title":"Look for unknown processes and connections on the node","needs_note":true},
  {"phase":"Fix","title":"Remove the privileged setting, host namespaces, and host paths from the manifest"},
  {"phase":"Fix","title":"Deploy the new manifest and test the application"},
  {"phase":"Check again","title":"Run a scan and see that the findings are resolved"}]'),
('Over-privileged identity', 'A service account or a user has more rights than it needs.', '[
  {"phase":"Review","title":"List the rights that the identity used in the audit log of the cluster","needs_note":true},
  {"phase":"Review","title":"Ask the owner which rights the application needs","needs_note":true},
  {"phase":"Fix","title":"Write a role with only these rights, and bind it in one namespace"},
  {"phase":"Fix","title":"Remove the old binding and test the application"},
  {"phase":"Check again","title":"Run a scan and see that the findings are resolved"}]'),
('Exploited vulnerability', 'An image has a vulnerability that CISA lists as exploited.', '[
  {"phase":"Impact","title":"Find every workload with this package, and see which ones are reachable","needs_note":true},
  {"phase":"Impact","title":"Look for signs of an attack since the vulnerability was published","needs_note":true},
  {"phase":"Fix","title":"Update the package or the base image, and build the image again"},
  {"phase":"Fix","title":"Deploy the new image to every workload"},
  {"phase":"Check again","title":"Scan the images and see that the findings are resolved"}]'),
('Possibly leaked secret', 'A secret was in the code, an image, or a place that too many people can read.', '[
  {"phase":"Verify","title":"Find out what the secret opens and where it was visible. Do not write the secret here","needs_note":true},
  {"phase":"Contain","title":"Replace the secret, and make the old one invalid"},
  {"phase":"Contain","title":"Look for use of the old secret by strangers","needs_note":true},
  {"phase":"Fix","title":"Move the secret to a secret store, and limit who can read it"},
  {"phase":"Check again","title":"Run a scan and see that the findings are resolved"}]');
