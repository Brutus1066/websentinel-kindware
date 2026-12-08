//! Turns upstream formats into domain types. Nothing here touches the
//! network or the database.

pub mod cve;
pub mod epss;
pub mod github;
pub mod kev;
pub mod lifecycle;
pub mod nvd;
pub mod osv;
pub mod vendor;

use serde::Deserialize;
use serde_json::{Map, Value};

use crate::domain::{Affected, Basis, Reference};
use crate::products;
use crate::text::{clean, clean_value};

// NVD republishes CVE records, so the two share these parts.

#[derive(Deserialize)]
struct RawText {
    lang: String,
    value: String,
}

#[derive(Deserialize)]
struct RawReference {
    url: String,
    #[serde(default)]
    tags: Vec<String>,
}

fn english(texts: &[RawText]) -> &str {
    texts
        .iter()
        .find(|t| t.lang.starts_with("en"))
        .or(texts.first())
        .map_or("", |t| t.value.as_str())
}

/// Reads the `affected` list of a CVE record, keeping watched products only.
fn vendor_statements(issuer: &str, list: &[Map<String, Value>]) -> Vec<Affected> {
    let mut found = Vec::new();
    for data in list {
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
            issuer: clean(issuer, 100),
            range: Value::Object(pick(&["defaultStatus", "versions"])),
            conditions: (!conditions.is_empty()).then_some(Value::Object(conditions)),
        });
    }
    found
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
            // NVD writes "Vendor Advisory", CVE records "vendor-advisory".
            let tagged = |tag: &str| {
                r.tags
                    .iter()
                    .any(|t| t.to_lowercase().replace('-', " ") == tag)
            };
            let from_vendor = VENDOR_SITES.iter().any(|site| r.url.starts_with(site));
            let kind = if tagged("exploit") {
                return None;
            } else if tagged("patch") {
                "patch"
            } else if tagged("mitigation") {
                "mitigation"
            } else if tagged("release notes") {
                "release"
            } else if tagged("vendor advisory") || from_vendor {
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
