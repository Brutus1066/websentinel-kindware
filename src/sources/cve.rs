//! Single records from the CVE Program's public API at cve.org.

use serde::Deserialize;
use serde_json::{Map, Value};

use super::{RawReference, RawText, english, references, vendor_statements};
use crate::domain::{Candidate, Score};
use crate::text::{clean, is_cve_id};

pub fn url(cve: &str) -> Option<String> {
    is_cve_id(cve).then(|| format!("https://cveawg.mitre.org/api/cve/{cve}"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Record {
    cve_metadata: Metadata,
    containers: Containers,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Metadata {
    cve_id: String,
    state: String,
    #[serde(default)]
    assigner_short_name: Option<String>,
    #[serde(default)]
    date_published: Option<String>,
    #[serde(default)]
    date_updated: Option<String>,
}

#[derive(Deserialize)]
struct Containers {
    cna: Container,
    #[serde(default)]
    adp: Vec<Container>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Container {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    provider_metadata: Provider,
    #[serde(default)]
    descriptions: Vec<RawText>,
    #[serde(default)]
    affected: Vec<Map<String, Value>>,
    #[serde(default)]
    metrics: Vec<Map<String, Value>>,
    #[serde(default)]
    references: Vec<RawReference>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct Provider {
    org_id: String,
}

pub fn parse(body: &[u8]) -> Result<Candidate, String> {
    let record: Record = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    let (meta, cna) = (record.cve_metadata, record.containers.cna);
    if !is_cve_id(&meta.cve_id) {
        return Err("the record has no valid id".into());
    }
    let issuer = clean(meta.assigner_short_name.as_deref().unwrap_or("issuer"), 100);
    let mut scores = scores(&issuer, &cna.metrics);
    let mut affected = vendor_statements(&issuer, &cna.affected);
    for extra in &record.containers.adp {
        let issuer = clean(&extra.provider_metadata.org_id, 100);
        scores.extend(self::scores(&issuer, &extra.metrics));
        affected.extend(vendor_statements(&issuer, &extra.affected));
    }
    let time = |text: Option<String>| -> Option<jiff::Timestamp> {
        let text = text?;
        let zone = if text.ends_with('Z') { "" } else { "Z" };
        format!("{text}{zone}").parse().ok()
    };
    let description = english(&cna.descriptions);
    let title = cna.title.filter(|t| !t.trim().is_empty());
    Ok(Candidate {
        cve: meta.cve_id,
        has_real_title: title.is_some(),
        title: clean(title.as_deref().unwrap_or(description), 160),
        summary: clean(description, 4000),
        rejected: Some(meta.state == "REJECTED"),
        upstream_status: None,
        published: time(meta.date_published),
        updated: time(meta.date_updated),
        scores,
        affected,
        references: references(&cna.references),
    })
}

fn scores(issuer: &str, metrics: &[Map<String, Value>]) -> Vec<Score> {
    let mut found = Vec::new();
    for (name, data) in metrics.iter().flatten() {
        if !name.starts_with("cvssV") {
            continue;
        }
        let text = |key: &str| data.get(key).and_then(Value::as_str).unwrap_or("");
        let score = data.get("baseScore").and_then(Value::as_f64);
        if let Some(score) = score.filter(|s| (0.0..=10.0).contains(s)) {
            found.push(Score {
                issuer: issuer.into(),
                scheme: clean(text("version"), 8),
                vector: clean(text("vectorString"), 300),
                score,
            });
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn reads_published_and_rejected_records() {
        let record = json!({
            "cveMetadata": { "cveId": "CVE-1900-0001", "state": "PUBLISHED",
                "assignerShortName": "php", "datePublished": "2026-11-19T14:43:19.430Z",
                "dateUpdated": "2026-11-22T00:13:05" },
            "containers": {
                "cna": { "title": "Real title", "descriptions": [{ "lang": "en-US", "value": "Text" }],
                    "affected": [{ "vendor": "PHP Group", "product": "PHP",
                        "versions": [{ "version": "0", "lessThan": "8.2.36", "status": "affected" }] }],
                    "metrics": [{ "format": "CVSS", "cvssV4_0": {
                        "version": "4.0", "vectorString": "x", "baseScore": 9.2 } }],
                    "references": [{ "url": "https://example.com/poc", "tags": ["exploit", "patch"] },
                        { "url": "https://example.com/fix", "tags": ["patch"] }] },
                "adp": [{ "providerMetadata": { "orgId": "adp" }, "metrics": [{ "other": {} }] }] }
        });
        let c = parse(record.to_string().as_bytes()).unwrap();
        assert_eq!(
            (c.title.as_str(), c.summary.as_str()),
            ("Real title", "Text")
        );
        assert_eq!(c.scores[0].score, 9.2);
        assert_eq!(c.affected.len(), 1);
        assert!(c.published.is_some() && c.updated.is_some());
        assert_eq!(c.references.len(), 1, "exploit links are dropped");

        let rejected = json!({
            "cveMetadata": { "cveId": "CVE-1900-0001", "state": "REJECTED" },
            "containers": { "cna": { "rejectedReasons": [] } } });
        let c = parse(rejected.to_string().as_bytes()).unwrap();
        assert_eq!(c.rejected, Some(true));
        assert!(parse(b"{}").is_err());
        assert!(url("../secret").is_none());
    }
}
