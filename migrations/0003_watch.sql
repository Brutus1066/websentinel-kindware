ALTER TABLE branches ADD COLUMN starts TEXT;

-- What `watch` has already told you, per way of telling.
CREATE TABLE alerts (
    key     TEXT NOT NULL,
    channel TEXT NOT NULL,
    sent_at TEXT NOT NULL,
    PRIMARY KEY (key, channel)
) STRICT;

INSERT INTO sources (name) VALUES ('github');

-- Advisories of the GitHub projects you asked to watch.
CREATE TABLE notices (
    repository TEXT NOT NULL,
    id         TEXT NOT NULL,
    cve        TEXT,
    severity   TEXT NOT NULL,
    summary    TEXT NOT NULL,
    published  TEXT NOT NULL,
    PRIMARY KEY (repository, id)
) STRICT;
