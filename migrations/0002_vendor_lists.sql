INSERT INTO sources (name) VALUES
    ('php-src'), ('httpd'), ('nginx.org'), ('cve'), ('epss'), ('lifecycle');

-- 0: cut from the description, 1: the CVE record's title, 2: the project's own
ALTER TABLE advisories ADD COLUMN title_rank INTEGER NOT NULL DEFAULT 0;
ALTER TABLE advisories ADD COLUMN cve_checked TEXT;

CREATE TABLE epss (
    cve   TEXT PRIMARY KEY,
    score REAL NOT NULL,
    date  TEXT NOT NULL
) STRICT;

CREATE TABLE branches (
    product_key TEXT NOT NULL,
    branch      TEXT NOT NULL,
    latest      TEXT NOT NULL,
    supported   INTEGER NOT NULL,
    ends        TEXT,
    PRIMARY KEY (product_key, branch)
) STRICT;
