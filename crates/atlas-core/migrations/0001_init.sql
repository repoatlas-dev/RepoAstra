-- Atlas v0.1.0 initial schema (PRAGMA application_id = 0x41544C53, user_version = 1)
-- Single source of truth shared between atlas-cli and atlas-desktop.

CREATE TABLE meta(
  k INTEGER PRIMARY KEY CHECK(k=1),
  db_revision INTEGER NOT NULL
);
INSERT INTO meta VALUES(1, 0);

CREATE TABLE scan_roots(
  id INTEGER PRIMARY KEY,
  path16 BLOB NOT NULL UNIQUE,
  label TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1,
  follow_symlinks INTEGER NOT NULL DEFAULT 0,
  max_depth INTEGER NOT NULL DEFAULT 5
);

CREATE TABLE scans(
  id TEXT PRIMARY KEY NOT NULL,
  state TEXT NOT NULL,
  cancel INTEGER NOT NULL DEFAULT 0,
  scope TEXT NOT NULL,
  coverage TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE scan_leases(
  k INTEGER PRIMARY KEY CHECK(k=1),
  epoch INTEGER NOT NULL,
  owner TEXT,
  scan_id TEXT REFERENCES scans,
  until_s INTEGER NOT NULL
);
INSERT INTO scan_leases VALUES(1, 0, NULL, NULL, 0);

CREATE TABLE locations(
  id INTEGER PRIMARY KEY,
  state TEXT NOT NULL CHECK(state IN ('present','missing','offline','inaccessible','unresolved')),
  volume BLOB,
  fid BLOB,
  display_path TEXT NOT NULL DEFAULT '',
  observed_s INTEGER NOT NULL,
  CHECK((volume IS NULL AND fid IS NULL) OR
        (volume IS NOT NULL AND fid IS NOT NULL AND length(volume)=8 AND length(fid)=16))
);
CREATE INDEX location_identity ON locations(volume, fid) WHERE fid IS NOT NULL;

CREATE TABLE location_paths(
  path16 BLOB PRIMARY KEY NOT NULL,
  loc INTEGER NOT NULL REFERENCES locations
);
CREATE INDEX paths_by_location ON location_paths(loc);

CREATE TABLE repositories(
  id INTEGER PRIMARY KEY,
  common_loc INTEGER NOT NULL UNIQUE REFERENCES locations
);

CREATE TABLE checkouts(
  id INTEGER PRIMARY KEY,
  repo INTEGER NOT NULL REFERENCES repositories,
  gitdir INTEGER NOT NULL UNIQUE REFERENCES locations,
  root INTEGER NOT NULL REFERENCES locations
);
CREATE INDEX checkouts_by_repo ON checkouts(repo);

CREATE TABLE projects(
  id TEXT PRIMARY KEY NOT NULL,
  name TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'git' CHECK(kind IN ('git','bare','directory','ghost')),
  git_detected INTEGER NOT NULL DEFAULT 0,
  git_trust TEXT NOT NULL DEFAULT 'na' CHECK(git_trust IN ('verified','untrusted','unavailable','cloud_offline','na')),
  root INTEGER REFERENCES locations,
  repo INTEGER REFERENCES repositories,
  co INTEGER REFERENCES checkouts
);
CREATE INDEX projects_by_repo ON projects(repo);
CREATE INDEX projects_by_checkout ON projects(co);
CREATE UNIQUE INDEX projects_unique_co ON projects(co) WHERE co IS NOT NULL;
CREATE UNIQUE INDEX projects_unique_bare_repo ON projects(repo) WHERE co IS NULL AND repo IS NOT NULL;
CREATE UNIQUE INDEX projects_unique_root_nongit ON projects(root) WHERE repo IS NULL AND co IS NULL AND root IS NOT NULL;

CREATE TABLE evidence(
  id INTEGER PRIMARY KEY,
  source TEXT NOT NULL,
  native_id BLOB NOT NULL,
  raw_locator BLOB,
  loc INTEGER REFERENCES locations,
  seen_s INTEGER NOT NULL,
  last_scan TEXT REFERENCES scans,
  absent_since_s INTEGER,
  meta TEXT NOT NULL DEFAULT '{}',
  UNIQUE(source, native_id)
);
CREATE INDEX evidence_by_source ON evidence(source, absent_since_s);
CREATE INDEX evidence_by_loc ON evidence(loc);

CREATE TABLE evidence_project(
  e INTEGER NOT NULL REFERENCES evidence,
  p TEXT NOT NULL REFERENCES projects,
  raw_locator_key BLOB NOT NULL DEFAULT X'',
  basis TEXT NOT NULL,
  raw_locator BLOB,
  loc INTEGER REFERENCES locations,
  last_scan TEXT REFERENCES scans,
  absent_since_s INTEGER,
  PRIMARY KEY(e, p, raw_locator_key)
);
CREATE INDEX evidence_by_project ON evidence_project(p, e);

CREATE TABLE project_edges(
  src TEXT NOT NULL REFERENCES projects,
  dst TEXT NOT NULL REFERENCES projects,
  kind TEXT NOT NULL,
  decision TEXT NOT NULL DEFAULT 'candidate',
  PRIMARY KEY(src, dst, kind),
  CHECK(src <> dst)
);
CREATE INDEX edges_by_dst ON project_edges(dst, kind);

CREATE TABLE checkout_obs(
  co INTEGER PRIMARY KEY REFERENCES checkouts,
  scan TEXT NOT NULL REFERENCES scans,
  facts TEXT NOT NULL
);

CREATE TABLE repo_obs(
  repo INTEGER PRIMARY KEY REFERENCES repositories,
  scan TEXT NOT NULL REFERENCES scans,
  facts TEXT NOT NULL
);

CREATE TABLE triage(
  p TEXT PRIMARY KEY NOT NULL REFERENCES projects,
  bucket INTEGER CHECK(bucket BETWEEN 1 AND 6),
  note TEXT NOT NULL DEFAULT '',
  user_revision INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX triage_by_bucket ON triage(bucket, p);

CREATE TABLE tags(
  p TEXT NOT NULL REFERENCES triage(p),
  tag TEXT NOT NULL,
  PRIMARY KEY(p, tag)
);
CREATE INDEX projects_by_tag ON tags(tag, p);

CREATE TABLE plans(
  id TEXT PRIMARY KEY NOT NULL,
  kind TEXT NOT NULL,
  at_revision INTEGER NOT NULL,
  created_s INTEGER NOT NULL,
  spec TEXT NOT NULL
);

CREATE TABLE action_runs(
  id TEXT PRIMARY KEY NOT NULL,
  plan TEXT NOT NULL UNIQUE REFERENCES plans,
  state TEXT NOT NULL CHECK(state IN ('pending','succeeded','partial','failed','unknown','cancelled')),
  created_s INTEGER NOT NULL
);

CREATE TABLE action_items(
  run TEXT NOT NULL REFERENCES action_runs,
  n INTEGER NOT NULL,
  state TEXT NOT NULL,
  intent TEXT NOT NULL,
  receipt TEXT,
  PRIMARY KEY(run, n)
);

PRAGMA application_id = 1096043603; -- 0x41544C53 ('ATLS')
PRAGMA user_version = 2;
