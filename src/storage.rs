//! SQLite storage. Every change to advisories is transactional, and a sync
//! position is saved together with the data it covers.

use std::collections::HashSet;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use jiff::{SignedDuration, Timestamp};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, params};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::clock::{days, stamp};
use crate::domain::{Affected, Basis, Branch, Candidate, Evidence, KevEntry, Score, Technology};
use crate::sources::epss::Likelihood;
use crate::sources::github::Notice;

const MIGRATIONS: &[&str] = &[
    include_str!("../migrations/0001_initial.sql"),
    include_str!("../migrations/0002_vendor_lists.sql"),
    include_str!("../migrations/0003_watch.sql"),
];

pub struct Storage {
    conn: Connection,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub new: u32,
    pub changed: u32,
    pub unrelated: u32,
}

impl Counts {
    pub fn add(&mut self, other: Counts) {
        self.new += other.new;
        self.changed += other.changed;
        self.unrelated += other.unrelated;
    }
}

#[derive(Debug, Clone)]
pub struct AdvisoryRow {
    pub id: String,
    pub title: String,
    pub rejected: bool,
    pub published: Option<String>,
    pub updated: Option<String>,
    pub technologies: Vec<String>,
    pub kev_added: Option<String>,
    /// EPSS, 0 to 1.
    pub likelihood: Option<f64>,
    pub scores: Vec<Score>,
}

#[derive(Debug, Clone)]
pub struct Details {
    pub summary: String,
    pub upstream_status: Option<String>,
    pub first_seen: String,
    pub affected: Vec<Affected>,
    /// (url, kind)
    pub references: Vec<(String, String)>,
    /// (event kind, time), oldest first
    pub history: Vec<(String, String)>,
    pub exploited: Option<Exploited>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Exploited {
    pub date_added: String,
    pub due_date: Option<String>,
    pub required_action: String,
    pub ransomware: String,
}

#[derive(Debug, Clone)]
pub struct SourceRow {
    pub name: String,
    pub health: String,
    pub last_attempt: Option<Timestamp>,
    pub last_success: Option<Timestamp>,
    pub next_retry: Option<Timestamp>,
    pub last_error: Option<String>,
}

impl SourceRow {
    /// Health as of now: a source that was fine long ago is stale, not fine.
    pub fn health_at(&self, now: Timestamp, stale_after_hours: u32) -> &str {
        let limit = SignedDuration::from_hours(stale_after_hours.into());
        match self.last_success {
            Some(at) if self.health == "ok" && now.duration_since(at) > limit => "stale",
            _ => &self.health,
        }
    }
}

impl Storage {
    /// Creates or upgrades the database. The caller must hold the writer lock.
    pub fn create_or_upgrade(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)
            .with_context(|| format!("cannot open the database {}", path.display()))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        Self::prepare(conn, Some(path), MIGRATIONS)
    }

    /// Opens an up-to-date database, and never creates or upgrades one.
    pub fn open(path: &Path) -> Result<Self> {
        if !path.exists() {
            bail!(
                "no database at {}; run `websentinel init` first",
                path.display()
            );
        }
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)
            .with_context(|| format!("cannot open the database {}", path.display()))?;
        if version(&conn)? < MIGRATIONS.len() {
            bail!("the database is from an older version; run `websentinel init` to upgrade it");
        }
        Self::prepare(conn, None, MIGRATIONS)
    }

    pub fn in_memory() -> Result<Self> {
        Self::prepare(Connection::open_in_memory()?, None, MIGRATIONS)
    }

    fn prepare(mut conn: Connection, path: Option<&Path>, migrations: &[&str]) -> Result<Self> {
        conn.busy_timeout(Duration::from_secs(10))?;
        conn.pragma_update(None, "foreign_keys", true)?;
        let current = version(&conn)?;
        if current > migrations.len() {
            bail!("the database is from a newer version; please update WebSentinel");
        }
        if let Some(path) = path
            && (1..migrations.len()).contains(&current)
        {
            let backup = path.with_extension(format!("v{current}.backup.db"));
            if !backup.exists() {
                conn.execute("VACUUM INTO ?1", [backup.to_string_lossy()])
                    .context("cannot back up the database before upgrading it")?;
            }
        }
        for (index, sql) in migrations.iter().enumerate().skip(current) {
            let tx = conn.transaction()?;
            tx.execute_batch(sql)?;
            tx.pragma_update(None, "user_version", index as i64 + 1)?;
            tx.commit()?;
        }
        Ok(Self { conn })
    }

    /// Runs SQLite's own consistency check.
    pub fn check(&self) -> Result<()> {
        let result: String = self
            .conn
            .query_row("PRAGMA quick_check", [], |r| r.get(0))?;
        if result != "ok" {
            bail!("the database is damaged: {result}");
        }
        Ok(())
    }

    pub fn source(&self, name: &str) -> Result<SourceRow> {
        let row = self.conn.query_row(
            "SELECT name, health, last_attempt, last_success, next_retry, last_error
             FROM sources WHERE name = ?1",
            [name],
            |r| {
                Ok(SourceRow {
                    name: r.get(0)?,
                    health: r.get(1)?,
                    last_attempt: parse_time(r.get(2)?),
                    last_success: parse_time(r.get(3)?),
                    next_retry: parse_time(r.get(4)?),
                    last_error: r.get(5)?,
                })
            },
        )?;
        Ok(row)
    }

    pub fn source_succeeded(&self, name: &str, now: Timestamp) -> Result<()> {
        self.conn.execute(
            "UPDATE sources SET health = 'ok', last_attempt = ?2, last_success = ?2,
             next_retry = NULL, last_error = NULL WHERE name = ?1",
            params![name, stamp(now)],
        )?;
        Ok(())
    }

    pub fn source_failed(
        &self,
        name: &str,
        now: Timestamp,
        health: &str,
        error: &str,
        next_retry: Option<Timestamp>,
    ) -> Result<()> {
        self.conn.execute(
            "UPDATE sources SET health = ?2, last_attempt = ?3, last_error = ?4, next_retry = ?5
             WHERE name = ?1",
            params![name, health, stamp(now), error, next_retry.map(stamp)],
        )?;
        Ok(())
    }

    pub fn cursor<T: DeserializeOwned>(&self, source: &str) -> Result<T> {
        let text: String = self.conn.query_row(
            "SELECT cursor_json FROM sources WHERE name = ?1",
            [source],
            |r| r.get(0),
        )?;
        serde_json::from_str(&text)
            .with_context(|| format!("the saved position of {source} is damaged"))
    }

    /// Stores records, and the position they bring us to, in one step.
    pub fn save<C: Serialize>(
        &mut self,
        name: &str,
        candidates: &[Candidate],
        watched: &[Technology],
        cursor: Option<&C>,
        now: Timestamp,
    ) -> Result<Counts> {
        let tx = self.conn.transaction()?;
        let source = source_id(&tx, name)?;
        let mut counts = Counts::default();
        for candidate in candidates {
            save_candidate(&tx, source, candidate, watched, now, &mut counts)?;
            if name == "nvd" {
                tx.execute(
                    "UPDATE advisories SET last_checked = ?2 WHERE canonical_id = ?1",
                    params![candidate.cve, stamp(now)],
                )?;
            }
        }
        if let Some(cursor) = cursor {
            save_cursor(&tx, source, cursor)?;
        }
        tx.commit()?;
        Ok(counts)
    }

    /// Replaces the whole catalogue, and records what that changes for the
    /// advisories we track.
    pub fn replace_kev<C: Serialize>(
        &mut self,
        entries: &[KevEntry],
        watched: &[Technology],
        cursor: &C,
        now: Timestamp,
    ) -> Result<Counts> {
        let tx = self.conn.transaction()?;
        let source = source_id(&tx, "kev")?;
        let before = listed(&tx)?;
        tx.execute("DELETE FROM kev", [])?;
        for e in entries {
            tx.prepare_cached(
                "INSERT OR REPLACE INTO kev
                     (cve, date_added, due_date, name, required_action, ransomware)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?
            .execute(params![
                e.cve,
                e.date_added,
                e.due_date,
                e.name,
                e.required_action,
                e.ransomware
            ])?;
        }
        let after = listed(&tx)?;

        let mut counts = Counts::default();
        let version = stamp(now);
        for (kind, these, others) in [
            ("exploitation_confirmed", &after, &before),
            ("exploitation_removed", &before, &after),
        ] {
            for (advisory, date) in these {
                if others.iter().any(|(other, _)| other.id == advisory.id) {
                    continue;
                }
                let fact = json!({ "date_added": date });
                let (old, new) = match kind {
                    "exploitation_removed" => (Some(&fact), None),
                    _ => (None, Some(&fact)),
                };
                advisory.event(&tx, kind, &version, old, new, now)?;
                counts.changed += 1;
            }
        }

        // Exploited flaws matter however old they are, so they are tracked
        // even when the NVD backfill does not reach them.
        for entry in entries {
            let Some(product) = entry.product.filter(|p| watched.contains(p)) else {
                counts.unrelated += 1;
                continue;
            };
            let id = match find(&tx, &entry.cve)? {
                Some(id) => id,
                None => {
                    let new = insert(&tx, &entry.cve, &entry.name, &entry.description, now)?;
                    let fact = json!({ "known_exploited": true });
                    new.event(&tx, "new_advisory", &version, None, Some(&fact), now)?;
                    counts.new += 1;
                    new.id
                }
            };
            add_product(&tx, id, product, "listed by CISA", now)?;
        }
        save_cursor(&tx, source, cursor)?;
        tx.commit()?;
        Ok(counts)
    }

    /// Advisories to look up one by one: those NVD has not described yet,
    /// then those not checked for a week. Searches cannot find a record
    /// again once it is withdrawn, because its description is replaced.
    pub fn refresh_queue(&self, now: Timestamp, limit: u32) -> Result<Vec<String>> {
        let mut query = self.conn.prepare(
            "SELECT canonical_id FROM (
                 SELECT a.canonical_id, a.first_seen, a.last_checked, EXISTS (
                     SELECT 1 FROM observations o JOIN sources s ON s.id = o.source_id
                     WHERE o.advisory_id = a.id AND s.name = 'nvd') AS described,
                     EXISTS (SELECT 1 FROM scores WHERE advisory_id = a.id) AS scored
                 FROM advisories a)
             WHERE last_checked < ?1
                OR (described = 0 AND (last_checked = first_seen OR last_checked < ?3))
             ORDER BY described, canonical_id NOT IN (SELECT cve FROM kev),
                 scored, CASE WHEN described THEN last_checked END, canonical_id LIMIT ?2",
        )?;
        let rows = query.query_map(
            params![stamp(now - days(7)), limit, stamp(now - days(1))],
            |r| r.get(0),
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Advisories to read from cve.org: never read ones, newest first, then
    /// those without a public record a day ago, then the rest weekly.
    pub fn cve_queue(&self, now: Timestamp, limit: u32) -> Result<Vec<String>> {
        let mut query = self.conn.prepare(
            "SELECT canonical_id FROM (
                 SELECT a.canonical_id, a.cve_checked, EXISTS (
                     SELECT 1 FROM observations o JOIN sources s ON s.id = o.source_id
                     WHERE o.advisory_id = a.id AND s.name = 'cve') AS described
                 FROM advisories a)
             WHERE cve_checked IS NULL OR cve_checked < ?1
                OR (described = 0 AND cve_checked < ?2)
             ORDER BY cve_checked IS NOT NULL, described, cve_checked, canonical_id DESC
             LIMIT ?3",
        )?;
        let (week, day) = (stamp(now - days(7)), stamp(now - days(1)));
        let rows = query.query_map(params![week, day, limit], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn mark_cve_checked(&self, cve: &str, now: Timestamp) -> Result<()> {
        self.conn.execute(
            "UPDATE advisories SET cve_checked = ?2 WHERE canonical_id = ?1",
            params![cve, stamp(now)],
        )?;
        Ok(())
    }

    pub fn save_likelihoods(&mut self, rows: &[Likelihood]) -> Result<()> {
        let tx = self.conn.transaction()?;
        for row in rows {
            tx.execute(
                "INSERT OR REPLACE INTO epss (cve, score, date) VALUES (?1, ?2, ?3)",
                params![row.cve, row.score, row.date],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn replace_branches(&mut self, product: Technology, branches: &[Branch]) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "DELETE FROM branches WHERE product_key = ?1",
            [product.key()],
        )?;
        for b in branches {
            tx.execute(
                "INSERT OR REPLACE INTO branches
                     (product_key, branch, latest, supported, ends, starts)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    product.key(),
                    b.name,
                    b.latest,
                    b.supported,
                    b.ends,
                    b.starts
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn branches(&self, product: Technology) -> Result<Vec<Branch>> {
        let mut query = self.conn.prepare(
            "SELECT branch, latest, supported, ends, starts FROM branches WHERE product_key = ?1",
        )?;
        let rows = query.query_map([product.key()], |r| {
            Ok(Branch {
                name: r.get(0)?,
                latest: r.get(1)?,
                supported: r.get(2)?,
                ends: r.get(3)?,
                starts: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn replace_notices(&mut self, repository: &str, notices: &[Notice]) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM notices WHERE repository = ?1", [repository])?;
        for n in notices {
            tx.execute(
                "INSERT OR REPLACE INTO notices
                     (repository, id, cve, severity, summary, published)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![repository, n.id, n.cve, n.severity, n.summary, n.published],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Newest first, for the projects asked about only.
    pub fn notices(&self, repositories: &[String]) -> Result<Vec<Notice>> {
        let mut query = self.conn.prepare(
            "SELECT repository, id, cve, severity, summary, published FROM notices
             ORDER BY published DESC, repository, id",
        )?;
        let rows = query.query_map([], |r| {
            Ok(Notice {
                repository: r.get(0)?,
                id: r.get(1)?,
                cve: r.get(2)?,
                severity: r.get(3)?,
                summary: r.get(4)?,
                published: r.get(5)?,
            })
        })?;
        let mut all = rows.collect::<rusqlite::Result<Vec<_>>>()?;
        all.retain(|n| repositories.contains(&n.repository));
        Ok(all)
    }

    pub fn was_sent(&self, key: &str, channel: &str) -> Result<bool> {
        let mut query = self
            .conn
            .prepare_cached("SELECT 1 FROM alerts WHERE key = ?1 AND channel = ?2")?;
        Ok(query.exists([key, channel])?)
    }

    pub fn mark_sent(&mut self, keys: &[&str], channel: &str, now: Timestamp) -> Result<()> {
        let tx = self.conn.transaction()?;
        for key in keys {
            tx.execute(
                "INSERT OR IGNORE INTO alerts (key, channel, sent_at) VALUES (?1, ?2, ?3)",
                params![key, channel, stamp(now)],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// (time, CVE, kind) of the latest changes, newest first.
    pub fn latest_events(&self, limit: u32) -> Result<Vec<(String, String, String)>> {
        let mut query = self.conn.prepare(
            "SELECT e.created_at, a.canonical_id, e.kind FROM events e
             JOIN advisories a ON a.id = e.advisory_id
             ORDER BY e.created_at DESC, a.published_at DESC LIMIT ?1",
        )?;
        let rows = query.query_map([limit], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The date CISA listed a flaw as exploited, whatever product it is in.
    pub fn exploited_since(&self, cve: &str) -> Result<Option<String>> {
        let mut query = self
            .conn
            .prepare_cached("SELECT date_added FROM kev WHERE cve = ?1")?;
        Ok(query.query_row([cve], |r| r.get(0)).optional()?)
    }

    pub fn mark_checked(&self, cve: &str, now: Timestamp) -> Result<()> {
        self.conn.execute(
            "UPDATE advisories SET last_checked = ?2 WHERE canonical_id = ?1",
            params![cve, stamp(now)],
        )?;
        Ok(())
    }

    /// Newest first.
    pub fn advisories(&self) -> Result<Vec<AdvisoryRow>> {
        let mut query = self.conn.prepare(
            "SELECT a.id, a.canonical_id, COALESCE(k.name, a.title), a.status = 'rejected',
                    a.published_at, a.updated_at, k.date_added, e.score
             FROM advisories a LEFT JOIN kev k ON k.cve = a.canonical_id
             LEFT JOIN epss e ON e.cve = a.canonical_id
             ORDER BY COALESCE(a.published_at, a.first_seen) DESC, a.canonical_id DESC",
        )?;
        let mut products = self.conn.prepare(
            "SELECT product_key FROM advisory_products WHERE advisory_id = ?1 ORDER BY 1",
        )?;
        let mut scores = self.conn.prepare(
            "SELECT issuer, scheme, vector, score FROM scores WHERE advisory_id = ?1
             ORDER BY issuer, scheme, vector",
        )?;
        let mut rows = query.query([])?;
        let mut found = Vec::new();
        while let Some(r) = rows.next()? {
            let id: i64 = r.get(0)?;
            let technologies = products.query_map([id], |p| p.get(0))?;
            let scores = scores.query_map([id], |s| {
                Ok(Score {
                    issuer: s.get(0)?,
                    scheme: s.get(1)?,
                    vector: s.get(2)?,
                    score: s.get(3)?,
                })
            })?;
            found.push(AdvisoryRow {
                id: r.get(1)?,
                title: r.get(2)?,
                rejected: r.get(3)?,
                published: r.get(4)?,
                updated: r.get(5)?,
                kev_added: r.get(6)?,
                likelihood: r.get(7)?,
                technologies: technologies.collect::<rusqlite::Result<_>>()?,
                scores: scores.collect::<rusqlite::Result<_>>()?,
            });
        }
        Ok(found)
    }

    /// Event kinds for one advisory, oldest first.
    pub fn event_kinds(&self, cve: &str) -> Result<Vec<String>> {
        let mut query = self.conn.prepare(
            "SELECT e.kind FROM events e JOIN advisories a ON a.id = e.advisory_id
             WHERE a.canonical_id = ?1 ORDER BY e.id",
        )?;
        let rows = query.query_map([cve], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Everything stored about one advisory beyond its list row.
    pub fn details(&self, cve: &str) -> Result<Option<Details>> {
        let found: Option<(i64, String, Option<String>, String)> = self
            .conn
            .query_row(
                "SELECT id, summary, upstream_status, first_seen FROM advisories
                 WHERE canonical_id = ?1",
                [cve],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((id, summary, upstream_status, first_seen)) = found else {
            return Ok(None);
        };

        let mut query = self.conn.prepare(
            "SELECT product_key, basis, issuer, range_json, conditions_json
             FROM affected_ranges WHERE advisory_id = ?1 ORDER BY product_key, basis DESC, id",
        )?;
        let mut rows = query.query([id])?;
        let mut affected = Vec::new();
        while let Some(r) = rows.next()? {
            let product: String = r.get(0)?;
            let basis: String = r.get(1)?;
            let range: String = r.get(3)?;
            let conditions: Option<String> = r.get(4)?;
            affected.push(Affected {
                product: Technology::from_key(&product)
                    .with_context(|| format!("unknown product {product} in the database"))?,
                basis: if basis == "cpe" {
                    Basis::Cpe
                } else {
                    Basis::Vendor
                },
                issuer: r.get(2)?,
                range: serde_json::from_str(&range)?,
                conditions: conditions.map(|c| serde_json::from_str(&c)).transpose()?,
            });
        }

        let mut query = self.conn.prepare(
            // Several sources link to the same page. The first kind in the
            // alphabet is also the most useful one: mitigation, patch, ...
            "SELECT url, MIN(kind) AS best FROM advisory_references WHERE advisory_id = ?1
             GROUP BY url ORDER BY best, url",
        )?;
        let references = query
            .query_map([id], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;

        let mut query = self
            .conn
            .prepare("SELECT kind, created_at FROM events WHERE advisory_id = ?1 ORDER BY id")?;
        let history = query
            .query_map([id], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;

        let exploited = self
            .conn
            .query_row(
                "SELECT date_added, due_date, required_action, ransomware FROM kev WHERE cve = ?1",
                [cve],
                |r| {
                    Ok(Exploited {
                        date_added: r.get(0)?,
                        due_date: r.get(1)?,
                        required_action: r.get(2)?,
                        ransomware: r.get(3)?,
                    })
                },
            )
            .optional()?;

        Ok(Some(Details {
            summary,
            upstream_status,
            first_seen,
            affected,
            references,
            history,
            exploited,
        }))
    }

    /// Ids of advisories with an event at or after `since`. An old advisory
    /// that is only new to this database is not news, unless it is exploited.
    pub fn changed_since(&self, since: Timestamp, old_days: u32) -> Result<HashSet<String>> {
        let mut query = self.conn.prepare(
            "SELECT DISTINCT a.canonical_id FROM events e
             JOIN advisories a ON a.id = e.advisory_id
             WHERE e.created_at >= ?1 AND (e.kind <> 'new_advisory'
                 OR a.published_at IS NULL
                 OR julianday(e.created_at) - julianday(a.published_at) <= ?2
                 OR a.canonical_id IN (SELECT cve FROM kev))",
        )?;
        let rows = query.query_map(params![stamp(since), old_days], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

fn version(conn: &Connection) -> Result<usize> {
    let version: i64 = conn
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .context("this is not a WebSentinel database")?;
    Ok(usize::try_from(version)?)
}

fn parse_time(text: Option<String>) -> Option<Timestamp> {
    text?.parse().ok()
}

fn source_id(tx: &Transaction, name: &str) -> Result<i64> {
    let id = tx.query_row("SELECT id FROM sources WHERE name = ?1", [name], |r| {
        r.get(0)
    })?;
    Ok(id)
}

fn save_cursor<C: Serialize>(tx: &Transaction, source: i64, cursor: &C) -> Result<()> {
    tx.execute(
        "UPDATE sources SET cursor_json = ?2 WHERE id = ?1",
        params![source, serde_json::to_string(cursor)?],
    )?;
    Ok(())
}

/// A stored advisory, to attach events to.
struct Stored {
    id: i64,
    cve: String,
}

impl Stored {
    /// `version` tells apart two changes with the same content, such as a
    /// score that goes up, down and up again.
    fn event(
        &self,
        tx: &Transaction,
        kind: &str,
        version: &str,
        before: Option<&Value>,
        after: Option<&Value>,
        now: Timestamp,
    ) -> Result<()> {
        let hash = sha256(&json!([self.cve, kind, version, before, after]).to_string());
        tx.execute(
            "INSERT OR IGNORE INTO events
                 (advisory_id, kind, semantic_hash, created_at, before_json, after_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                self.id,
                kind,
                hash,
                stamp(now),
                before.map(Value::to_string),
                after.map(Value::to_string)
            ],
        )?;
        Ok(())
    }
}

/// Tracked advisories in the CISA catalogue, with the date they were added.
fn listed(tx: &Transaction) -> Result<Vec<(Stored, String)>> {
    let mut query = tx.prepare(
        "SELECT a.id, a.canonical_id, k.date_added
         FROM advisories a JOIN kev k ON k.cve = a.canonical_id",
    )?;
    let rows = query.query_map([], |r| {
        let stored = Stored {
            id: r.get(0)?,
            cve: r.get(1)?,
        };
        Ok((stored, r.get(2)?))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

fn find(tx: &Transaction, cve: &str) -> Result<Option<i64>> {
    let mut query = tx.prepare_cached(
        "SELECT advisory_id FROM aliases WHERE namespace = 'cve' AND external_id = ?1",
    )?;
    Ok(query.query_row([cve], |r| r.get(0)).optional()?)
}

fn insert(
    tx: &Transaction,
    cve: &str,
    title: &str,
    summary: &str,
    now: Timestamp,
) -> Result<Stored> {
    tx.execute(
        "INSERT INTO advisories (canonical_id, title, summary, status, first_seen, last_checked)
         VALUES (?1, ?2, ?3, 'active', ?4, ?4)",
        params![cve, title, summary, stamp(now)],
    )?;
    let id = tx.last_insert_rowid();
    tx.execute(
        "INSERT INTO aliases (namespace, external_id, advisory_id) VALUES ('cve', ?1, ?2)",
        params![cve, id],
    )?;
    Ok(Stored {
        id,
        cve: cve.into(),
    })
}

fn add_product(
    tx: &Transaction,
    id: i64,
    product: Technology,
    reason: &str,
    now: Timestamp,
) -> Result<()> {
    tx.execute(
        "INSERT OR IGNORE INTO advisory_products (advisory_id, product_key, reason, first_seen)
         VALUES (?1, ?2, ?3, ?4)",
        params![id, product.key(), reason, stamp(now)],
    )?;
    Ok(())
}

fn sha256(text: &str) -> String {
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn save_candidate(
    tx: &Transaction,
    source: i64,
    candidate: &Candidate,
    watched: &[Technology],
    now: Timestamp,
    counts: &mut Counts,
) -> Result<()> {
    let existing = find(tx, &candidate.cve)?;
    let relevant = candidate
        .affected
        .iter()
        .any(|a| watched.contains(&a.product));
    let stored = match existing {
        Some(id) => Stored {
            id,
            cve: candidate.cve.clone(),
        },
        None if relevant && candidate.rejected != Some(true) => insert(
            tx,
            &candidate.cve,
            &candidate.title,
            &candidate.summary,
            now,
        )?,
        None => {
            counts.unrelated += 1;
            return Ok(());
        }
    };
    update_details(tx, source, &stored, candidate, now)?;

    let previous: Option<(String, String)> = tx
        .query_row(
            "SELECT semantic_hash, evidence_json FROM observations
             WHERE advisory_id = ?1 AND source_id = ?2 ORDER BY id DESC LIMIT 1",
            params![stored.id, source],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let (old_hash, old) = match previous {
        Some((hash, text)) => (hash, Some(serde_json::from_str::<Evidence>(&text)?)),
        None => (String::new(), None),
    };

    // A withdrawn record arrives empty. Keep what was known before it.
    let mut new = candidate.evidence();
    if let (true, Some(old)) = (new.rejected, &old) {
        new.scores.clone_from(&old.scores);
        new.affected.clone_from(&old.affected);
    }
    let text = serde_json::to_string(&new)?;
    let hash = sha256(&text);
    if hash == old_hash {
        return Ok(());
    }
    let updated = candidate.updated.map(stamp).unwrap_or_default();
    tx.execute(
        "INSERT INTO observations
             (advisory_id, source_id, observed_at, source_updated_at, semantic_hash, evidence_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![stored.id, source, stamp(now), updated, hash, text],
    )?;
    replace_facts(tx, stored.id, source, &new)?;

    let event = |kind: &str, before: Option<Value>, after: Value| {
        stored.event(tx, kind, &updated, before.as_ref(), Some(&after), now)
    };
    // Only a source that changes its mind changes the status. Otherwise one
    // that is slow to notice would keep undoing the others.
    let was: bool = tx.query_row(
        "SELECT status = 'rejected' FROM advisories WHERE id = ?1",
        [stored.id],
        |r| r.get(0),
    )?;
    let changed_its_mind = old.as_ref().is_some_and(|o| o.rejected) != new.rejected;
    if changed_its_mind && was != new.rejected {
        let (status, kind) = match new.rejected {
            true => ("rejected", "withdrawn"),
            false => ("active", "reinstated"),
        };
        tx.execute(
            "UPDATE advisories SET status = ?2 WHERE id = ?1",
            params![stored.id, status],
        )?;
        event(kind, Some(json!(was)), json!(new.rejected))?;
    }
    match old {
        Some(old) => {
            if old.scores != new.scores {
                event("score_changed", Some(json!(old.scores)), json!(new.scores))?;
            }
            if old.affected != new.affected {
                event(
                    "affected_changed",
                    Some(json!(old.affected)),
                    json!(new.affected),
                )?;
            }
            counts.changed += 1;
        }
        None if existing.is_none() => {
            event("new_advisory", None, json!(new))?;
            counts.new += 1;
        }
        // First details from this source for an advisory already announced.
        None => {}
    }
    Ok(())
}

/// Everything whose change is not worth an event.
fn update_details(
    tx: &Transaction,
    source: i64,
    stored: &Stored,
    candidate: &Candidate,
    now: Timestamp,
) -> Result<()> {
    let published = candidate.published.map(stamp);
    let rank = match candidate.rejected {
        None => {
            // A project's list: dates are rough, so they only fill a gap.
            tx.execute(
                "UPDATE advisories SET published_at = COALESCE(published_at, ?2) WHERE id = ?1",
                params![stored.id, published],
            )?;
            2
        }
        Some(rejected) => {
            tx.execute(
                "UPDATE advisories SET upstream_status = COALESCE(?2, upstream_status),
                     published_at = COALESCE(?3, published_at), updated_at = COALESCE(?4, updated_at)
                 WHERE id = ?1",
                params![
                    stored.id,
                    candidate.upstream_status,
                    published,
                    candidate.updated.map(stamp),
                ],
            )?;
            if rejected {
                return Ok(());
            }
            i64::from(candidate.has_real_title)
        }
    };
    if !candidate.title.is_empty() {
        tx.execute(
            "UPDATE advisories SET title = ?2, title_rank = ?3 WHERE id = ?1 AND title_rank <= ?3",
            params![stored.id, candidate.title, rank],
        )?;
    }
    if !candidate.summary.is_empty() {
        tx.execute(
            "UPDATE advisories SET summary = ?2 WHERE id = ?1",
            params![stored.id, candidate.summary],
        )?;
    }
    for affected in &candidate.affected {
        let reason = format!("named as affected by {}", affected.issuer);
        add_product(tx, stored.id, affected.product, &reason, now)?;
    }
    tx.execute(
        "DELETE FROM advisory_references WHERE advisory_id = ?1 AND source_id = ?2",
        params![stored.id, source],
    )?;
    for reference in &candidate.references {
        tx.execute(
            "INSERT OR IGNORE INTO advisory_references
                 (advisory_id, source_id, url, kind, first_seen)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![stored.id, source, reference.url, reference.kind, stamp(now)],
        )?;
    }
    Ok(())
}

fn replace_facts(tx: &Transaction, id: i64, source: i64, evidence: &Evidence) -> Result<()> {
    tx.execute(
        "DELETE FROM scores WHERE advisory_id = ?1 AND source_id = ?2",
        params![id, source],
    )?;
    tx.execute(
        "DELETE FROM affected_ranges WHERE advisory_id = ?1 AND source_id = ?2",
        params![id, source],
    )?;
    for s in &evidence.scores {
        tx.execute(
            "INSERT INTO scores (advisory_id, source_id, issuer, scheme, vector, score)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![id, source, s.issuer, s.scheme, s.vector, s.score],
        )?;
    }
    for a in &evidence.affected {
        tx.execute(
            "INSERT INTO affected_ranges
                 (advisory_id, source_id, product_key, basis, issuer, range_json, conditions_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                id,
                source,
                a.product.key(),
                a.basis.key(),
                a.issuer,
                a.range.to_string(),
                a.conditions.as_ref().map(Value::to_string)
            ],
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creating_twice_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.db");
        assert!(Storage::open(&path).is_err());
        assert!(!path.exists(), "reading must not create a database");
        Storage::create_or_upgrade(&path).unwrap();
        let again = Storage::create_or_upgrade(&path).unwrap();
        again.check().unwrap();
        assert_eq!(again.source("nvd").unwrap().health, "never");
        Storage::open(&path).unwrap();
    }

    #[test]
    fn upgrades_back_up_first_and_failed_ones_roll_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.db");
        Storage::create_or_upgrade(&path).unwrap();

        let broken = [MIGRATIONS, &["CREATE TABLE extra (x); SELECT broken;"]].concat();
        let conn = Connection::open(&path).unwrap();
        assert!(Storage::prepare(conn, Some(&path), &broken).is_err());
        let backup = format!("test.v{}.backup.db", MIGRATIONS.len());
        assert!(dir.path().join(backup).exists());
        Storage::open(&path).unwrap().check().unwrap();

        // Only works if the failed attempt left no `extra` table behind.
        let good = [MIGRATIONS, &["CREATE TABLE extra (x);"]].concat();
        let conn = Connection::open(&path).unwrap();
        Storage::prepare(conn, Some(&path), &good).unwrap();
        let error = Storage::open(&path).err().unwrap().to_string();
        assert!(error.contains("newer version"), "{error}");
    }

    #[test]
    fn a_database_from_version_0_1_keeps_its_data() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.db");
        let conn = Connection::open(&path).unwrap();
        let old = Storage::prepare(conn, None, &MIGRATIONS[..1]).unwrap();
        old.conn
            .execute_batch(
                "INSERT INTO advisories
                     (canonical_id, title, summary, status, first_seen, last_checked)
                 VALUES ('CVE-1900-0001', 'Old', '', 'active', '2026', '2026');
                 UPDATE sources SET cursor_json = '{\"kept\":1}' WHERE name = 'nvd';",
            )
            .unwrap();
        drop(old);
        assert!(Storage::open(&path).is_err(), "reading must not upgrade");
        let new = Storage::create_or_upgrade(&path).unwrap();
        assert!(dir.path().join("test.v1.backup.db").exists());
        assert_eq!(new.advisories().unwrap()[0].title, "Old");
        assert_eq!(new.cursor::<Value>("nvd").unwrap(), json!({ "kept": 1 }));
        for (name, _, _) in crate::config::Config::default().feeds() {
            new.source(name).unwrap();
        }
        let queue = new.cve_queue(Timestamp::now(), 10).unwrap();
        assert_eq!(queue, ["CVE-1900-0001"]);
    }
}
