//! SQLite storage. Every change to advisories is transactional, and a sync
//! position is saved together with the data it covers.

use std::collections::HashSet;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, TimeDelta, Utc};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, params};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::clock::stamp;
use crate::domain::{Affected, Basis, Candidate, Evidence, KevEntry, Score, Technology};

const MIGRATIONS: &[&str] = &[include_str!("../migrations/0001_initial.sql")];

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
    pub last_attempt: Option<DateTime<Utc>>,
    pub last_success: Option<DateTime<Utc>>,
    pub next_retry: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
}

impl SourceRow {
    /// Health as of now: a source that was fine long ago is stale, not fine.
    pub fn health_at(&self, now: DateTime<Utc>, stale_after_hours: u32) -> &str {
        let limit = TimeDelta::hours(stale_after_hours.into());
        match self.last_success {
            Some(at) if self.health == "ok" && now - at > limit => "stale",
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

    pub fn source_succeeded(&self, name: &str, now: DateTime<Utc>) -> Result<()> {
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
        now: DateTime<Utc>,
        health: &str,
        error: &str,
        next_retry: Option<DateTime<Utc>>,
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

    /// Stores NVD records, and the position they bring us to, in one step.
    pub fn save_nvd<C: Serialize>(
        &mut self,
        candidates: &[Candidate],
        watched: &[Technology],
        cursor: Option<&C>,
        now: DateTime<Utc>,
    ) -> Result<Counts> {
        let tx = self.conn.transaction()?;
        let source = source_id(&tx, "nvd")?;
        let mut counts = Counts::default();
        for candidate in candidates {
            save_candidate(&tx, source, candidate, watched, now, &mut counts)?;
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
        now: DateTime<Utc>,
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
    /// then those not checked since `before`. Searches cannot find a record
    /// again once it is withdrawn, because its description is replaced.
    pub fn refresh_queue(&self, before: DateTime<Utc>, limit: u32) -> Result<Vec<String>> {
        let mut query = self.conn.prepare(
            "SELECT canonical_id FROM (
                 SELECT a.canonical_id, a.last_checked, EXISTS (
                     SELECT 1 FROM observations o JOIN sources s ON s.id = o.source_id
                     WHERE o.advisory_id = a.id AND s.name = 'nvd') AS described
                 FROM advisories a)
             WHERE described = 0 OR last_checked < ?1
             ORDER BY described, last_checked, canonical_id LIMIT ?2",
        )?;
        let rows = query.query_map(params![stamp(before), limit], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn mark_checked(&self, cve: &str, now: DateTime<Utc>) -> Result<()> {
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
                    a.published_at, a.updated_at, k.date_added
             FROM advisories a LEFT JOIN kev k ON k.cve = a.canonical_id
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
            "SELECT url, kind FROM advisory_references WHERE advisory_id = ?1 ORDER BY kind, url",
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

    /// Ids of advisories with an event at or after `since`.
    pub fn changed_since(&self, since: DateTime<Utc>) -> Result<HashSet<String>> {
        let mut query = self.conn.prepare(
            "SELECT DISTINCT a.canonical_id FROM events e
             JOIN advisories a ON a.id = e.advisory_id WHERE e.created_at >= ?1",
        )?;
        let rows = query.query_map([stamp(since)], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

fn version(conn: &Connection) -> Result<usize> {
    let version: i64 = conn
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .context("this is not a WebSentinel database")?;
    Ok(usize::try_from(version)?)
}

fn parse_time(text: Option<String>) -> Option<DateTime<Utc>> {
    let time = DateTime::parse_from_rfc3339(&text?).ok()?;
    Some(time.with_timezone(&Utc))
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
        now: DateTime<Utc>,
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
    now: DateTime<Utc>,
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
    now: DateTime<Utc>,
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
    now: DateTime<Utc>,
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
        None if relevant && !candidate.rejected => insert(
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
    if let (true, Some(old)) = (candidate.rejected, &old) {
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
    match old {
        Some(old) => {
            if old.rejected != new.rejected {
                let kind = if new.rejected {
                    "withdrawn"
                } else {
                    "reinstated"
                };
                event(kind, Some(json!(old.rejected)), json!(new.rejected))?;
            }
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
        // First NVD details for an advisory already announced through CISA.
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
    now: DateTime<Utc>,
) -> Result<()> {
    tx.execute(
        "UPDATE advisories SET status = ?2, upstream_status = ?3, published_at = ?4,
             updated_at = ?5, last_checked = ?6
         WHERE id = ?1",
        params![
            stored.id,
            if candidate.rejected {
                "rejected"
            } else {
                "active"
            },
            candidate.upstream_status,
            candidate.published.map(stamp),
            candidate.updated.map(stamp),
            stamp(now),
        ],
    )?;
    if candidate.rejected {
        return Ok(());
    }
    tx.execute(
        "UPDATE advisories SET title = ?2, summary = ?3 WHERE id = ?1",
        params![stored.id, candidate.title, candidate.summary],
    )?;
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

        let broken = [MIGRATIONS[0], "CREATE TABLE extra (x); SELECT broken;"];
        let conn = Connection::open(&path).unwrap();
        assert!(Storage::prepare(conn, Some(&path), &broken).is_err());
        assert!(dir.path().join("test.v1.backup.db").exists());
        Storage::open(&path).unwrap().check().unwrap();

        // Only works if the failed attempt left no `extra` table behind.
        let good = [MIGRATIONS[0], "CREATE TABLE extra (x);"];
        let conn = Connection::open(&path).unwrap();
        Storage::prepare(conn, Some(&path), &good).unwrap();
        let error = Storage::open(&path).err().unwrap().to_string();
        assert!(error.contains("newer version"), "{error}");
    }
}
