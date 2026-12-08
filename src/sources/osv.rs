//! OSV.dev: Debian and Ubuntu packages, and libraries from lock files.
//!
//! Distributions fix flaws without changing the upstream version, so only
//! their own data can say whether a package is affected.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::http::{FetchError, Fetcher};
use crate::text::{clean, is_cve_id};
use crate::version::{Version, compare_packages};

const QUERY: &str = "https://api.osv.dev/v1/query";
const BATCH: &str = "https://api.osv.dev/v1/querybatch";
const BATCH_SIZE: usize = 1000;
const MAX_PAGES: usize = 20;

#[derive(Debug, Clone, Deserialize)]
pub struct Record {
    pub id: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    details: String,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    upstream: Vec<String>,
    #[serde(default)]
    pub withdrawn: Option<String>,
    #[serde(default)]
    affected: Vec<Affected>,
    #[serde(default)]
    database_specific: Value,
}

#[derive(Debug, Clone, Deserialize)]
struct Affected {
    #[serde(default)]
    package: Package,
    #[serde(default)]
    ranges: Vec<Range>,
    #[serde(default)]
    ecosystem_specific: Value,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct Package {
    #[serde(default)]
    name: String,
    #[serde(default)]
    ecosystem: String,
}

#[derive(Debug, Clone, Deserialize)]
struct Range {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    events: Vec<Event>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct Event {
    introduced: Option<String>,
    fixed: Option<String>,
    last_affected: Option<String>,
}

impl Record {
    pub fn title(&self) -> String {
        let text = [&self.summary, &self.details]
            .into_iter()
            .find(|t| !t.trim().is_empty());
        clean(text.map_or("no description", |t| t), 160)
    }

    /// GitHub's rating, when the record comes from there.
    pub fn severity(&self) -> Option<String> {
        let text = self.database_specific.get("severity")?.as_str()?;
        Some(clean(text, 12).to_uppercase())
    }

    pub fn cves(&self) -> Vec<&str> {
        let own = self.id.split_once("CVE-").map(|(prefix, _)| prefix.len());
        let own = own.map(|at| &self.id[at..]);
        let mut found: Vec<&str> = own
            .into_iter()
            .chain(
                self.aliases
                    .iter()
                    .chain(&self.upstream)
                    .map(String::as_str),
            )
            .filter(|id| is_cve_id(id))
            .collect();
        found.sort_unstable();
        found.dedup();
        found
    }

    /// The nearest fixed release above `version`.
    pub fn fixed_after(&self, package: &str, version: &str) -> Option<String> {
        let current = Version::parse(version)?;
        let fixed = self
            .affected
            .iter()
            .filter(|a| a.package.name.eq_ignore_ascii_case(package))
            .flat_map(|a| &a.ranges)
            .filter(|r| r.kind != "GIT")
            .flat_map(|r| &r.events)
            .filter_map(|e| Version::parse(e.fixed.as_deref()?));
        let nearest = fixed.filter(|f| *f > current).min()?;
        Some(nearest.to_string())
    }
}

/// `debian-13` or `ubuntu-24.04`, in OSV's spelling.
pub fn ecosystem(distribution: &str) -> Option<String> {
    let digits = |s: &str, length| s.len() == length && s.bytes().all(|b| b.is_ascii_digit());
    match distribution.split_once('-')? {
        ("debian", release) if digits(release, 2) => Some(format!("Debian:{release}")),
        ("ubuntu", release) => {
            let (year, month) = release.split_once('.')?;
            if !digits(year, 2) || !digits(month, 2) {
                return None;
            }
            let even = year.parse::<u32>().ok()? % 2 == 0;
            let lts = if even && month == "04" { ":LTS" } else { "" };
            Some(format!("Ubuntu:{release}{lts}"))
        }
        _ => None,
    }
}

/// Everything known about one package. Only its name and the distribution
/// are sent; versions are compared here.
pub fn package(fetcher: &Fetcher, ecosystem: &str, name: &str) -> Result<Vec<Record>, FetchError> {
    #[derive(Deserialize)]
    struct Page {
        #[serde(default)]
        vulns: Vec<Record>,
        #[serde(default)]
        next_page_token: Option<String>,
    }
    let mut query = json!({ "package": { "name": name, "ecosystem": ecosystem } });
    let mut found = Vec::new();
    for _ in 0..MAX_PAGES {
        let page: Page = read(&fetcher.post(QUERY, &query.to_string())?.body)?;
        found.extend(page.vulns);
        match page.next_page_token.filter(|t| !t.is_empty()) {
            Some(token) => query["page_token"] = json!(token),
            None => return Ok(found),
        }
    }
    Err(FetchError::Malformed("too many pages".into()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State<'a> {
    Fixed,
    /// The release that fixes it, if there is one.
    Affected(Option<&'a str>),
    /// The distribution considers it no real problem.
    Unimportant,
    Unclear,
}

/// What a distribution says about each CVE for one package version.
pub fn states<'a>(
    records: &'a [Record],
    ecosystem: &str,
    name: &str,
    version: &str,
) -> BTreeMap<&'a str, (State<'a>, &'a Record)> {
    let mut found = BTreeMap::new();
    // Notices such as DSA and USN cover several flaws at once, so they only
    // speak for flaws that have no record of their own.
    let (single, notices): (Vec<_>, Vec<_>) = records.iter().partition(|r| r.id.contains("CVE-"));
    for (record, is_notice) in single
        .into_iter()
        .map(|r| (r, false))
        .chain(notices.into_iter().map(|r| (r, true)))
    {
        if record.withdrawn.is_some() {
            continue;
        }
        let Some(affected) = record
            .affected
            .iter()
            .find(|a| a.package.name == name && a.package.ecosystem == ecosystem)
        else {
            continue;
        };
        let state = state(affected, version);
        for cve in record.cves() {
            if is_notice && found.contains_key(cve) {
                continue;
            }
            found.insert(cve, (state, record));
        }
    }
    found
}

fn state<'a>(affected: &'a Affected, version: &str) -> State<'a> {
    let is_below = |end: &str| compare_packages(version, end).is_lt();
    let mut readable = false;
    let mut result = State::Fixed;
    for range in affected.ranges.iter().filter(|r| r.kind == "ECOSYSTEM") {
        // Events are in order: introduced, fixed, introduced again...
        let mut open = false;
        let mut fix = None;
        for event in &range.events {
            if let Some(start) = &event.introduced {
                readable = true;
                if start == "0" || !is_below(start) {
                    open = true;
                    fix = None;
                }
            } else if let Some(end) = &event.fixed {
                if open && !is_below(end) {
                    open = false;
                } else if open && fix.is_none() {
                    fix = Some(end.as_str());
                }
            } else if let Some(last) = &event.last_affected
                && compare_packages(version, last).is_gt()
            {
                open = false;
            }
        }
        if open {
            result = State::Affected(fix);
        }
    }
    if !readable {
        return State::Unclear;
    }
    let urgency = affected.ecosystem_specific.get("urgency");
    let unimportant = urgency.and_then(Value::as_str) == Some("unimportant");
    match result {
        State::Affected(_) if unimportant => State::Unimportant,
        other => other,
    }
}

/// A library from a lock file.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Library {
    pub ecosystem: &'static str,
    pub name: String,
    pub version: String,
}

/// Ids of the flaws that affect each library, in the same order.
pub fn libraries(fetcher: &Fetcher, all: &[Library]) -> Result<Vec<Vec<String>>, FetchError> {
    #[derive(Deserialize)]
    struct Answer {
        results: Vec<Found>,
    }
    #[derive(Deserialize)]
    struct Found {
        #[serde(default)]
        vulns: Vec<Id>,
        #[serde(default)]
        next_page_token: Option<String>,
    }
    #[derive(Deserialize)]
    struct Id {
        id: String,
    }
    let mut found = vec![Vec::new(); all.len()];
    let mut todo: Vec<(usize, Option<String>)> = (0..all.len()).map(|i| (i, None)).collect();
    let mut rounds = 0;
    while !todo.is_empty() {
        rounds += 1;
        if rounds > MAX_PAGES {
            return Err(FetchError::Malformed("too many pages".into()));
        }
        let mut next = Vec::new();
        for batch in todo.chunks(BATCH_SIZE) {
            let queries: Vec<_> = batch
                .iter()
                .map(|(index, token)| {
                    let l = &all[*index];
                    let mut query = json!({ "version": l.version,
                        "package": { "name": l.name, "ecosystem": l.ecosystem } });
                    if let Some(token) = token {
                        query["page_token"] = json!(token);
                    }
                    query
                })
                .collect();
            let body = json!({ "queries": queries }).to_string();
            let answer: Answer = read(&fetcher.post(BATCH, &body)?.body)?;
            // Answers are matched by position, so a short list is unusable.
            if answer.results.len() != batch.len() {
                return Err(FetchError::Malformed("incomplete answer".into()));
            }
            for ((index, _), result) in batch.iter().zip(answer.results) {
                found[*index].extend(result.vulns.into_iter().map(|v| v.id));
                if let Some(token) = result.next_page_token.filter(|t| !t.is_empty()) {
                    next.push((*index, Some(token)));
                }
            }
        }
        todo = next;
    }
    Ok(found)
}

pub fn record(fetcher: &Fetcher, id: &str) -> Result<Record, FetchError> {
    if id.len() > 80
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    {
        return Err(FetchError::Malformed("unexpected id".into()));
    }
    let url = format!("https://api.osv.dev/v1/vulns/{id}");
    read(&fetcher.get(&url, &[])?.body)
}

fn read<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, FetchError> {
    serde_json::from_slice(body).map_err(|e| FetchError::Malformed(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(id: &str, events: Value, urgency: &str) -> Record {
        serde_json::from_value(
            json!({ "id": id, "upstream": ["CVE-1900-0001", "CVE-1900-0002"],
            "affected": [{ "package": { "name": "nginx", "ecosystem": "Debian:13" },
                "ranges": [{ "type": "ECOSYSTEM", "events": events }],
                "ecosystem_specific": { "urgency": urgency } }] }),
        )
        .unwrap()
    }

    fn one(version: &str, events: Value) -> State<'static> {
        let records = vec![record("DSA-1", events, "")].leak();
        states(records, "Debian:13", "nginx", version)["CVE-1900-0001"].0
    }

    #[test]
    fn names_distributions() {
        assert_eq!(ecosystem("debian-13").unwrap(), "Debian:13");
        assert_eq!(ecosystem("ubuntu-24.04").unwrap(), "Ubuntu:24.04:LTS");
        assert_eq!(ecosystem("ubuntu-25.04").unwrap(), "Ubuntu:25.04");
        assert_eq!(ecosystem("ubuntu-25.10").unwrap(), "Ubuntu:25.10");
        for bad in [
            "debian",
            "debian-trixie",
            "fedora-43",
            "ubuntu-24",
            "Debian-13",
        ] {
            assert_eq!(ecosystem(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_backported_fix_counts_as_fixed() {
        let events = json!([{ "introduced": "0" }, { "fixed": "1.26.3-3+deb13u2" }]);
        let before = one("1.26.3-3+deb13u1", events.clone());
        assert_eq!(before, State::Affected(Some("1.26.3-3+deb13u2")));
        assert_eq!(one("1.26.3-3+deb13u2", events.clone()), State::Fixed);
        assert_eq!(one("1.26.3-3+deb13u10", events), State::Fixed);
        let unfixed = json!([{ "introduced": "0" }]);
        assert_eq!(one("1.26.3-3", unfixed), State::Affected(None));
        let again = json!([{ "introduced": "0" }, { "fixed": "1.0-1" }, { "introduced": "2.0-1" }]);
        assert_eq!(one("1.5-1", again.clone()), State::Fixed);
        assert_eq!(one("2.0-1", again), State::Affected(None));
        assert_eq!(one("1.0-1", json!([])), State::Unclear);
    }

    #[test]
    fn a_flaws_own_record_outranks_a_notice() {
        let open = json!([{ "introduced": "0" }]);
        let mut own = record("DEBIAN-CVE-1900-0001", open.clone(), "unimportant");
        own.upstream.truncate(1);
        let records = [record("DSA-1", open, ""), own];
        let found = states(&records, "Debian:13", "nginx", "1.0-1");
        assert_eq!(found["CVE-1900-0001"].0, State::Unimportant);
        assert_eq!(found["CVE-1900-0002"].0, State::Affected(None));
    }
}
