-- What an image is made of. Two clusters with the same image share it.
CREATE TABLE image_contents (
  digest       TEXT PRIMARY KEY,
  system       TEXT NOT NULL,
  release      TEXT NOT NULL,
  layers       TEXT NOT NULL,
  not_assessed TEXT NOT NULL,
  -- A newer version of KubeHunt can read more, and then reads the image again.
  tool         TEXT NOT NULL,
  read_at      INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE image_packages (
  id              INTEGER PRIMARY KEY,
  digest          TEXT NOT NULL REFERENCES image_contents(digest) ON DELETE CASCADE,
  ecosystem       TEXT NOT NULL,
  name            TEXT NOT NULL,
  version         TEXT NOT NULL,
  source          TEXT NOT NULL,
  source_version  TEXT NOT NULL,
  purl            TEXT NOT NULL,
  path            TEXT NOT NULL,
  -- What the last scan knows about the package.
  severity        TEXT NOT NULL DEFAULT 'none',
  severity_rank   INTEGER NOT NULL DEFAULT -1,
  vulnerabilities INTEGER NOT NULL DEFAULT 0,
  exploited       INTEGER NOT NULL DEFAULT 0
);
-- The lists read only this index, and never the wide rows.
CREATE INDEX image_packages_list ON image_packages(digest, ecosystem, name, version, severity, severity_rank, exploited, vulnerabilities);
CREATE INDEX image_packages_name ON image_packages(name, ecosystem);

-- The images that the workloads of a cluster use.
CREATE TABLE cluster_images (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  cluster_id      TEXT NOT NULL REFERENCES clusters(id) ON UPDATE CASCADE ON DELETE CASCADE,
  reference       TEXT NOT NULL,
  -- The digest that the nodes name, which can be an index of several images.
  referenced      TEXT NOT NULL,
  digest          TEXT REFERENCES image_contents(digest),
  system          TEXT NOT NULL,
  packages        INTEGER NOT NULL,
  severity        TEXT NOT NULL,
  severity_rank   INTEGER NOT NULL,
  risk            INTEGER NOT NULL,
  counts          TEXT NOT NULL,
  vulnerabilities INTEGER NOT NULL,
  exploited       INTEGER NOT NULL,
  error           TEXT NOT NULL,
  not_assessed    TEXT NOT NULL,
  scanned_at      INTEGER NOT NULL,
  UNIQUE (cluster_id, reference, referenced)
);
CREATE INDEX cluster_images_digest ON cluster_images(digest);

CREATE TABLE image_uses (
  image_id  INTEGER NOT NULL REFERENCES cluster_images(id) ON DELETE CASCADE,
  namespace TEXT NOT NULL,
  kind      TEXT NOT NULL,
  name      TEXT NOT NULL,
  team      TEXT NOT NULL,
  PRIMARY KEY (image_id, namespace, kind, name)
) WITHOUT ROWID;
