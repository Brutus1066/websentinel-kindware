//! NVD CVE API 2.0.
//!
//! Since April 2026 NVD analyses only some CVEs itself, so most records have
//! no `configurations`. The issuer's own `affected` data is read as well.

use chrono::{DateTime, NaiveDateTime, SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::domain::{Affected, Basis, Candidate, Reference, Score};
use crate::products::{self, Query};
use crate::text::{clean, clean_value, is_cve_id};

const BASE: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";
pub const PAGE_SIZE: u32 = 1000;
/// NVD allows at most 120 days between the two dates.
pub const MAX_WINDOW_DAYS: i64 = 119;

pub fn window_url(query: Query, start: DateTime<Utc>, end: DateTime<Utc>, index: u32) -> String {
    let time = |t: DateTime<Utc>| encode(&t.to_rfc3339_opts(SecondsFormat::Millis, true));
    let filter = match query {
        Query::Phrase(phrase) => format!("keywordSearch={}&keywordExactMatch", encode(phrase)),
        Query::Cpe(cpe) => format!("virtualMatchString={}", encode(cpe)),
    };
    format!(
        "{BASE}?{filter}&lastModStartDate={}&lastModEndDate={}&resultsPerPage={PAGE_SIZE}&startIndex={index}",
        time(start),
        time(end)
    )
}

pub fn cve_url(cve: &str) -> String {
    format!("{BASE}?cveId={}", encode(cve))
}

fn encode(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub struct Page {
    pub start: u32,
    pub total: u32,
    /// Records on this page, readable or not.
    pub count: u32,
    pub candidates: Vec<Candidate>,
    pub malformed: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawPage {
    start_index: u32,
    total_results: u32,
    vulnerabilities: Vec<Value>,
}

#[derive(Deserialize)]
struct RawItem {
    cve: RawCve,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawCve {
    id: String,
    published: String,
    last_modified: String,
    vuln_status: String,
    descriptions: Vec<RawText>,
    #[serde(default)]
    affected: Vec<RawAffected>,
    #[serde(default)]
    metrics: Map<String, Value>,
    #[serde(default)]
    configurations: Vec<Value>,
    #[serde(default)]
    references: Vec<RawReference>,
}

#[derive(Deserialize)]
struct RawText {
    lang: String,
    value: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawAffected {
    source: String,
    #[serde(default)]
    affected_data: Vec<Map<String, Value>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawMetric {
    source: String,
    cvss_data: RawCvss,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawCvss {
    version: String,
    vector_string: String,
    base_score: f64,
}

#[derive(Deserialize)]
struct RawReference {
    url: String,
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Deserialize)]
struct RawConfiguration {
    #[serde(default)]
    operator: Option<String>,
    #[serde(default)]
    negate: bool,
    nodes: Vec<RawNode>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawNode {
    #[serde(default)]
    negate: bool,
    #[serde(default)]
    cpe_match: Vec<Map<String, Value>>,
}

/// An unreadable record is counted, not fatal, so it cannot hide the others.
pub fn parse(body: &[u8]) -> Result<Page, String> {
    let raw: RawPage = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    let mut page = Page {
        start: raw.start_index,
        total: raw.total_results,
        count: raw.vulnerabilities.len() as u32,
        candidates: Vec::new(),
        malformed: 0,
    };
    for item in raw.vulnerabilities {
        match candidate(item) {
            Some(candidate) => page.candidates.push(candidate),
            None => page.malformed += 1,
        }
    }
    Ok(page)
}

fn candidate(item: Value) -> Option<Candidate> {
    let cve = serde_json::from_value::<RawItem>(item).ok()?.cve;
    if !is_cve_id(&cve.id) {
        return None;
    }
    let description = cve
        .descriptions
        .iter()
        .find(|d| d.lang == "en")
        .or(cve.descriptions.first())
        .map_or("", |d| d.value.as_str());
    let mut affected = vendor_ranges(&cve.affected);
    affected.extend(cpe_ranges(&cve.configurations)?);
    Some(Candidate {
        title: clean(description, 160),
        summary: clean(description, 4000),
        rejected: cve.vuln_status.eq_ignore_ascii_case("rejected"),
        upstream_status: clean(&cve.vuln_status, 64),
        published: Some(time(&cve.published)?),
        updated: Some(time(&cve.last_modified)?),
        scores: scores(&cve.metrics)?,
        affected,
        references: references(&cve.references),
        cve: cve.id,
    })
}

/// NVD writes UTC times without saying so.
fn time(text: &str) -> Option<DateTime<Utc>> {
    let text = text.trim_end_matches('Z');
    let naive = NaiveDateTime::parse_from_str(text, "%Y-%m-%dT%H:%M:%S%.f").ok()?;
    Some(naive.and_utc())
}

fn scores(metrics: &Map<String, Value>) -> Option<Vec<Score>> {
    let mut found = Vec::new();
    for (name, entries) in metrics {
        if !name.starts_with("cvssMetric") {
            continue;
        }
        for metric in serde_json::from_value::<Vec<RawMetric>>(entries.clone()).ok()? {
            let cvss = metric.cvss_data;
            if !(0.0..=10.0).contains(&cvss.base_score) {
                return None;
            }
            found.push(Score {
                issuer: clean(&metric.source, 100),
                scheme: clean(&cvss.version, 8),
                vector: clean(&cvss.vector_string, 300),
                score: cvss.base_score,
            });
        }
    }
    Some(found)
}

fn vendor_ranges(statements: &[RawAffected]) -> Vec<Affected> {
    let mut found = Vec::new();
    for statement in statements {
        for data in &statement.affected_data {
            let text = |key: &str| data.get(key).and_then(Value::as_str).unwrap_or("");
            let Some(product) = products::from_vendor(text("vendor"), text("product")) else {
                continue;
            };
            let versions = data.get("versions").and_then(Value::as_array);
            let any_affected =
                versions.is_some_and(|all| all.iter().any(|v| v["status"] == "affected"));
            if !any_affected && text("defaultStatus") != "affected" {
                continue;
            }
            let pick = |keys: &[&str]| -> Map<String, Value> {
                keys.iter()
                    .filter_map(|k| Some((k.to_string(), clean_value(data.get(*k)?))))
                    .collect()
            };
            let conditions = pick(&["modules", "platforms", "packageName"]);
            found.push(Affected {
                product,
                basis: Basis::Vendor,
                issuer: clean(&statement.source, 100),
                range: Value::Object(pick(&["defaultStatus", "versions"])),
                conditions: (!conditions.is_empty()).then_some(Value::Object(conditions)),
            });
        }
    }
    found
}

fn cpe_ranges(configurations: &[Value]) -> Option<Vec<Affected>> {
    let mut found = Vec::new();
    for value in configurations {
        let config: RawConfiguration = serde_json::from_value(value.clone()).ok()?;
        if config.negate {
            continue;
        }
        // Anything beyond a plain list of versions is kept whole, so that a
        // requirement such as "only on Windows" is never lost.
        let conditional = config.operator.as_deref() == Some("AND")
            || config.nodes.len() > 1
            || config.nodes.iter().any(|n| n.negate);
        let nodes = config.nodes.iter().filter(|n| !n.negate);
        for item in nodes.flat_map(|n| &n.cpe_match) {
            // `vulnerable: false` marks the surroundings, not the flaw.
            if item.get("vulnerable") != Some(&Value::Bool(true)) {
                continue;
            }
            let criteria = item.get("criteria").and_then(Value::as_str).unwrap_or("");
            let Some(product) = products::from_cpe(criteria) else {
                continue;
            };
            let mut range = item.clone();
            range.remove("matchCriteriaId");
            range.remove("vulnerable");
            found.push(Affected {
                product,
                basis: Basis::Cpe,
                issuer: "nvd@nist.gov".into(),
                range: clean_value(&json!(range)),
                conditions: conditional.then(|| clean_value(value)),
            });
        }
    }
    Some(found)
}

const VENDOR_SITES: [&str; 9] = [
    "https://www.php.net/",
    "https://bugs.php.net/",
    "https://github.com/php/php-src/",
    "https://httpd.apache.org/",
    "https://lists.apache.org/",
    "https://nginx.org/",
    "https://mailman.nginx.org/",
    "https://github.com/nginx/nginx/",
    "https://my.f5.com/",
];

/// Keeps links that help someone fix the problem. Exploit links are dropped.
fn references(raw: &[RawReference]) -> Vec<Reference> {
    raw.iter()
        .filter(|r| is_plain_https(&r.url))
        .filter_map(|r| {
            let tagged = |tag: &str| r.tags.iter().any(|t| t == tag);
            let from_vendor = VENDOR_SITES.iter().any(|site| r.url.starts_with(site));
            let kind = if tagged("Exploit") {
                return None;
            } else if tagged("Patch") {
                "patch"
            } else if tagged("Mitigation") {
                "mitigation"
            } else if tagged("Release Notes") {
                "release"
            } else if tagged("Vendor Advisory") || from_vendor {
                "vendor"
            } else {
                return None;
            };
            Some(Reference {
                url: r.url.clone(),
                kind,
            })
        })
        .take(50)
        .collect()
}

/// Only characters that are harmless in a terminal, HTML and BBCode.
fn is_plain_https(url: &str) -> bool {
    url.starts_with("https://")
        && url.len() <= 500
        && url
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"\"'<>[]\\`".contains(&b))
}
