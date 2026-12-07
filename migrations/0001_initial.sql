CREATE TABLE sources (
    id           INTEGER PRIMARY KEY,
    name         TEXT NOT NULL UNIQUE,
    cursor_json  TEXT NOT NULL DEFAULT '{}',
    last_attempt TEXT,
    last_success TEXT,
    next_retry   TEXT,
    health       TEXT NOT NULL DEFAULT 'never',
    last_error   TEXT
) STRICT;

INSERT INTO sources (name) VALUES ('nvd'), ('kev');

CREATE TABLE advisories (
    id              INTEGER PRIMARY KEY,
    canonical_id    TEXT NOT NULL UNIQUE,
    title           TEXT NOT NULL,
    summary         TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('active', 'rejected')),
    upstream_status TEXT,
    published_at    TEXT,
    updated_at      TEXT,
    first_seen      TEXT NOT NULL,
    last_checked    TEXT NOT NULL
) STRICT;
CREATE INDEX advisories_updated ON advisories (updated_at);
CREATE INDEX advisories_checked ON advisories (last_checked);

CREATE TABLE aliases (
    namespace   TEXT NOT NULL,
    external_id TEXT NOT NULL,
    advisory_id INTEGER NOT NULL REFERENCES advisories (id) ON DELETE CASCADE,
    PRIMARY KEY (namespace, external_id)
) STRICT;
CREATE INDEX aliases_advisory ON aliases (advisory_id);

-- Append-only: one row each time a source's facts about an advisory change.
CREATE TABLE observations (
    id                INTEGER PRIMARY KEY,
    advisory_id       INTEGER NOT NULL REFERENCES advisories (id) ON DELETE CASCADE,
    source_id         INTEGER NOT NULL REFERENCES sources (id),
    observed_at       TEXT NOT NULL,
    source_updated_at TEXT,
    semantic_hash     TEXT NOT NULL,
    evidence_json     TEXT NOT NULL
) STRICT;
CREATE INDEX observations_latest ON observations (advisory_id, source_id, id);

CREATE TABLE scores (
    advisory_id INTEGER NOT NULL REFERENCES advisories (id) ON DELETE CASCADE,
    source_id   INTEGER NOT NULL REFERENCES sources (id),
    issuer      TEXT NOT NULL,
    scheme      TEXT NOT NULL,
    vector      TEXT NOT NULL,
    score       REAL NOT NULL
) STRICT;
CREATE INDEX scores_advisory ON scores (advisory_id);

CREATE TABLE affected_ranges (
    id              INTEGER PRIMARY KEY,
    advisory_id     INTEGER NOT NULL REFERENCES advisories (id) ON DELETE CASCADE,
    source_id       INTEGER NOT NULL REFERENCES sources (id),
    product_key     TEXT NOT NULL,
    basis           TEXT NOT NULL CHECK (basis IN ('vendor', 'cpe')),
    issuer          TEXT NOT NULL,
    range_json      TEXT NOT NULL,
    conditions_json TEXT
) STRICT;
CREATE INDEX affected_product ON affected_ranges (product_key, advisory_id);
CREATE INDEX affected_advisory ON affected_ranges (advisory_id);

-- Why an advisory is tracked. Never removed, so withdrawn records stay visible.
CREATE TABLE advisory_products (
    advisory_id INTEGER NOT NULL REFERENCES advisories (id) ON DELETE CASCADE,
    product_key TEXT NOT NULL,
    reason      TEXT NOT NULL,
    first_seen  TEXT NOT NULL,
    PRIMARY KEY (advisory_id, product_key)
) STRICT;

CREATE TABLE advisory_references (
    advisory_id INTEGER NOT NULL REFERENCES advisories (id) ON DELETE CASCADE,
    source_id   INTEGER NOT NULL REFERENCES sources (id),
    url         TEXT NOT NULL,
    kind        TEXT NOT NULL,
    first_seen  TEXT NOT NULL,
    PRIMARY KEY (advisory_id, source_id, url)
) STRICT;

-- Mirror of the whole CISA catalogue, so a CVE seen later is still recognised.
CREATE TABLE kev (
    cve             TEXT PRIMARY KEY,
    date_added      TEXT NOT NULL,
    due_date        TEXT,
    name            TEXT NOT NULL,
    required_action TEXT NOT NULL,
    ransomware      TEXT NOT NULL
) STRICT;

CREATE TABLE events (
    id            INTEGER PRIMARY KEY,
    advisory_id   INTEGER REFERENCES advisories (id) ON DELETE CASCADE,
    kind          TEXT NOT NULL,
    semantic_hash TEXT NOT NULL UNIQUE,
    created_at    TEXT NOT NULL,
    before_json   TEXT,
    after_json    TEXT
) STRICT;
CREATE INDEX events_created ON events (created_at);
CREATE INDEX events_advisory ON events (advisory_id);
