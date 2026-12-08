//! The projects' own lists of flaws: php-src on GitHub, httpd.apache.org and
//! nginx.org. They are first with the news and exact about versions.
//!
//! Ranges are rewritten in the form CVE records use, so there is one way to
//! read them. Text we cannot read is passed on as it is, which the assessment
//! treats as unknown.

use serde::Deserialize;
use serde_json::{Value, json};

use super::is_plain_https;
use crate::domain::{Affected, Basis, Candidate, Reference, Technology};
use crate::text::{clean, is_cve_id};
use crate::version::Version;

const PHP: &str = "php/php-src";
const HTTPD: &str = "httpd.apache.org";
const NGINX: &str = "nginx.org";
pub const PROJECTS: [&str; 3] = [PHP, HTTPD, NGINX];

pub const PHP_URL: &str =
    "https://api.github.com/repos/php/php-src/security-advisories?per_page=100";
pub const HTTPD_URL: &str = "https://httpd.apache.org/security/vulnerabilities_24.html";
pub const NGINX_URL: &str = "https://nginx.org/en/security_advisories.html";

fn candidate(cve: &str, title: &str, affected: Affected) -> Candidate {
    Candidate {
        cve: cve.into(),
        title: clean(title, 160),
        has_real_title: true,
        summary: String::new(),
        rejected: None,
        upstream_status: None,
        published: None,
        updated: None,
        scores: Vec::new(),
        affected: vec![affected],
        references: Vec::new(),
    }
}

fn statement(
    product: Technology,
    issuer: &str,
    versions: Vec<Value>,
    conditions: Value,
) -> Affected {
    let has_conditions = conditions.as_object().is_some_and(|c| !c.is_empty());
    Affected {
        product,
        basis: Basis::Vendor,
        issuer: issuer.into(),
        range: json!({ "defaultStatus": "unaffected", "versions": versions }),
        conditions: has_conditions.then_some(conditions),
    }
}

/// Never a plain number, so it cannot be taken for one exact release.
fn unreadable(text: &str) -> Value {
    json!({ "version": format!("(stated as: {})", clean(text, 200)), "status": "affected" })
}

// ---- PHP ----

#[derive(Deserialize)]
struct PhpAdvisory {
    ghsa_id: String,
    cve_id: Option<String>,
    summary: String,
    published_at: Option<jiff::Timestamp>,
    #[serde(default)]
    vulnerabilities: Vec<PhpRange>,
}

#[derive(Deserialize)]
struct PhpRange {
    package: Option<PhpPackage>,
    vulnerable_version_range: Option<String>,
}

#[derive(Deserialize)]
struct PhpPackage {
    name: Option<String>,
}

pub fn php(body: &[u8]) -> Result<Vec<Candidate>, String> {
    let all: Vec<PhpAdvisory> = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    let mut found = Vec::new();
    for advisory in all {
        let Some(cve) = advisory.cve_id.filter(|id| is_cve_id(id)) else {
            continue;
        };
        let mut versions = Vec::new();
        let mut modules: Vec<String> = Vec::new();
        let mut limited = true;
        for range in &advisory.vulnerabilities {
            let text = range.vulnerable_version_range.as_deref().unwrap_or("");
            versions.push(php_range(text).unwrap_or_else(|| unreadable(text)));
            let name = range.package.as_ref().and_then(|p| p.name.as_deref());
            match name.map(|n| clean(n, 60)) {
                Some(n) if n.starts_with("ext-") || n.starts_with("sapi-") => {
                    if !modules.contains(&n) {
                        modules.push(n);
                    }
                }
                _ => limited = false,
            }
        }
        if versions.is_empty() {
            versions.push(unreadable("not stated"));
        }
        let conditions = if limited && !modules.is_empty() {
            json!({ "modules": modules })
        } else {
            json!({})
        };
        let statement = statement(Technology::Php, PHP, versions, conditions);
        let mut item = candidate(&cve, &advisory.summary, statement);
        item.published = advisory.published_at;
        let id = advisory.ghsa_id;
        if id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            item.references.push(Reference {
                url: format!("https://github.com/php/php-src/security/advisories/{id}"),
                kind: "vendor",
            });
        }
        found.push(item);
    }
    Ok(found)
}

/// PHP lists each release line by itself: `< 8.3.32` next to `< 8.4.21` is
/// about 8.3 only, not about every 8.2 release as well.
fn php_range(text: &str) -> Option<Value> {
    // A bare number is the release it was found in, not the affected range.
    if !text.trim().starts_with(['<', '>']) {
        return None;
    }
    let mut entry = constraints(text)?;
    if entry["version"] == "0" {
        let end = entry.get("lessThan").or(entry.get("lessThanOrEqual"))?;
        let line = Version::parse(end.as_str()?)?.branch();
        entry["version"] = json!(format!("{line}.0"));
    }
    Some(entry)
}

pub fn php_page_is_full(body: &[u8]) -> bool {
    serde_json::from_slice::<Vec<serde::de::IgnoredAny>>(body).is_ok_and(|all| all.len() >= 100)
}

/// Reads `>= 8.2.0, < 8.2.36` and Apache's `<=2.4.48, !<2.4.17`.
fn constraints(text: &str) -> Option<Value> {
    let mut entry = json!({ "version": "0", "status": "affected" });
    let mut bounded = false;
    for part in text.split(',').map(str::trim) {
        let end = part.find(|c: char| c.is_ascii_digit())?;
        let (operator, version) = part.split_at(end);
        Version::parse(version)?;
        let key = match operator.trim() {
            ">=" | "!<" => "version",
            "<" => "lessThan",
            "<=" => "lessThanOrEqual",
            "=" | "" if !text.contains(',') => {
                return Some(json!({ "version": version, "status": "affected" }));
            }
            _ => return None,
        };
        bounded |= key != "version";
        entry[key] = json!(version);
    }
    if !bounded {
        entry["lessThan"] = json!("*");
    }
    Some(entry)
}

// ---- Apache ----

pub fn httpd(page: &str) -> Result<Vec<Candidate>, String> {
    const START: &str = "<h3 id=\"CVE-";
    let mut found = Vec::new();
    let starts: Vec<_> = page.match_indices(START).map(|(at, _)| at).collect();
    for (index, &at) in starts.iter().enumerate() {
        let end = starts.get(index + 1).copied().unwrap_or(page.len());
        let item = &page[at..end];
        let cve = between(item, "<h3 id=\"", "\"").unwrap_or("");
        if !is_cve_id(cve) {
            return Err(format!("unexpected entry {:?}", clean(cve, 40)));
        }
        let title = between(item, "<name ", "</name>")
            .and_then(|t| t.split_once('>'))
            .map(|(_, title)| plain(title))
            .ok_or_else(|| format!("no title for {cve}"))?;
        let versions = match between(item, "Affects</td><td class=\"cve-value\">", "</td>") {
            Some(text) => httpd_versions(&plain(text)),
            None => vec![unreadable("not stated")],
        };
        let name_end = title
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .unwrap_or(title.len());
        let conditions = match &title[..name_end] {
            name if name.starts_with("mod_") => json!({ "modules": [name] }),
            _ => json!({}),
        };
        let statement = statement(Technology::ApacheHttpd, HTTPD, versions, conditions);
        let mut item = candidate(cve, &title, statement);
        // The release heading above the entry carries the date.
        item.published = page[..at]
            .rfind("<time datetime=\"")
            .and_then(|t| between(&page[t..], "\"", "\""))
            .and_then(|date| format!("{date}T00:00:00Z").parse().ok());
        item.references.push(Reference {
            url: format!("{HTTPD_URL}#{cve}"),
            kind: "vendor",
        });
        found.push(item);
    }
    not_empty(found)
}

fn httpd_versions(text: &str) -> Vec<Value> {
    let text = text.trim();
    if text.contains(['<', '>']) {
        return vec![constraints(text).unwrap_or_else(|| unreadable(text))];
    }
    let read = |part: &str| -> Option<Value> {
        let part = part.trim();
        for (word, key) in [("through", "lessThanOrEqual"), ("before", "lessThan")] {
            if let Some((from, to)) = part.split_once(word) {
                let (from, to) = (from.trim(), to.trim());
                let from = if from.is_empty() { "0" } else { from };
                Version::parse(from)?;
                Version::parse(to)?;
                return Some(json!({ "version": from, key: to, "status": "affected" }));
            }
        }
        Version::parse(part)?;
        Some(json!({ "version": part, "status": "affected" }))
    };
    text.split(',')
        .map(|part| read(part).unwrap_or_else(|| unreadable(part)))
        .collect()
}

// ---- nginx ----

pub fn nginx(page: &str) -> Result<Vec<Candidate>, String> {
    let mut found = Vec::new();
    for item in page.split("<li><p>").skip(1) {
        let item = item.split("</li>").next().unwrap_or(item);
        let mut cves = Vec::new();
        for (at, marker) in item.match_indices("CVERecord?id=") {
            let rest = &item[at + marker.len()..];
            let id = rest.split('"').next().unwrap_or("");
            if is_cve_id(id) && !cves.contains(&id) {
                cves.push(id);
            }
        }
        if cves.is_empty() {
            continue; // One advisory from 2010 never got a CVE.
        }
        let title = plain(item.split("<br>").next().unwrap_or(""));
        let line = |label: &str| {
            item.split("<br>")
                .map(plain)
                .find_map(|l| l.strip_prefix(label).map(|rest| rest.trim().to_string()))
        };
        let vulnerable =
            line("Vulnerable:").ok_or_else(|| format!("no versions for {}", cves[0]))?;
        let (windows, vulnerable) = match vulnerable.strip_prefix("nginx/Windows") {
            Some(rest) => (true, rest.trim().to_string()),
            None => (false, vulnerable),
        };
        let mut versions: Vec<_> = vulnerable.split(',').map(nginx_range).collect();
        versions.extend(nginx_fixed(&line("Not vulnerable:").unwrap_or_default()));
        let conditions = if windows {
            json!({ "platforms": ["Windows"] })
        } else {
            json!({})
        };
        for cve in cves {
            let statement = statement(
                Technology::Nginx,
                NGINX,
                versions.clone(),
                conditions.clone(),
            );
            let mut entry = candidate(cve, &title, statement);
            let links = item.split("href=\"").skip(1);
            entry.references = links
                .filter_map(|l| l.split('"').next())
                .filter(|url| url.starts_with("https://my.f5.com/") && is_plain_https(url))
                .map(|url| Reference {
                    url: url.into(),
                    kind: "vendor",
                })
                .collect();
            entry.references.push(Reference {
                url: NGINX_URL.into(),
                kind: "vendor",
            });
            found.push(entry);
        }
    }
    not_empty(found)
}

/// `0.6.18-1.31.8`, `1.25.3` or `all`.
fn nginx_range(text: &str) -> Value {
    let text = text.trim();
    if text == "all" {
        return json!({ "version": "0", "lessThan": "*", "status": "affected" });
    }
    let (from, to) = text.split_once('-').unwrap_or((text, text));
    if Version::parse(from).is_none() || Version::parse(to).is_none() {
        return unreadable(text);
    }
    json!({ "version": from, "lessThanOrEqual": to, "status": "affected" })
}

/// `1.31.9+, 1.30.7+`: the newest holds for everything after it, the others
/// only within their own line.
fn nginx_fixed(text: &str) -> Vec<Value> {
    let mut fixed: Vec<_> = text
        .split(',')
        .filter_map(|v| Version::parse(v.trim().strip_suffix('+')?))
        .collect();
    fixed.sort();
    let newest = fixed.pop();
    let mut entries: Vec<_> = fixed
        .iter()
        .map(|v| {
            json!({ "version": v.to_string(), "status": "unaffected",
                    "lessThanOrEqual": format!("{}.*", v.branch()) })
        })
        .collect();
    if let Some(v) = newest {
        entries.push(json!({ "version": v.to_string(), "lessThan": "*", "status": "unaffected" }));
    }
    entries
}

// ---- shared ----

fn not_empty(found: Vec<Candidate>) -> Result<Vec<Candidate>, String> {
    if found.is_empty() {
        return Err("no advisories found; the page may have changed".into());
    }
    Ok(found)
}

fn between<'a>(text: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let (_, rest) = text.split_once(start)?;
    rest.split_once(end).map(|(found, _)| found)
}

/// Drops tags and decodes the few entities these pages use.
fn plain(html: &str) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    for c in html.chars() {
        match c {
            '<' => in_tag = true,
            '>' if in_tag => in_tag = false,
            _ if !in_tag => out.push(c),
            _ => {}
        }
    }
    let out = out
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&amp;", "&");
    clean(&out, 4000)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn versions(c: &Candidate) -> &Value {
        &c.affected[0].range["versions"]
    }

    #[test]
    fn reads_nginx() {
        let found = nginx(include_str!("../../fixtures/nginx.html")).unwrap();
        assert_eq!(found.len(), 3, "the entry without a CVE is skipped");
        assert_eq!(found[0].title, "DEMO: use-after-free in HTTP/2");
        assert_eq!(
            *versions(&found[0]),
            json!([
                { "version": "1.9.5", "lessThanOrEqual": "1.31.8", "status": "affected" },
                { "version": "1.30.7", "lessThanOrEqual": "1.30.*", "status": "unaffected" },
                { "version": "1.31.9", "lessThan": "*", "status": "unaffected" }
            ])
        );
        assert_eq!(
            found[1].affected[0].conditions,
            Some(json!({ "platforms": ["Windows"] }))
        );
        assert_eq!(versions(&found[2])[0]["lessThan"], "*");
    }

    #[test]
    fn reads_every_way_apache_writes_versions() {
        for (text, expected) in [
            (
                "2.4.55 through 2.4.70",
                json!([{ "version": "2.4.55", "lessThanOrEqual": "2.4.70", "status": "affected" }]),
            ),
            (
                " through 2.4.57",
                json!([{ "version": "0", "lessThanOrEqual": "2.4.57", "status": "affected" }]),
            ),
            (
                "2.4.30 before 2.4.66",
                json!([{ "version": "2.4.30", "lessThan": "2.4.66", "status": "affected" }]),
            ),
            (
                "<=2.4.48, !<2.4.17",
                json!([{ "version": "2.4.17", "lessThanOrEqual": "2.4.48", "status": "affected" }]),
            ),
            (
                "2.4.18, 2.4.17",
                json!([{ "version": "2.4.18", "status": "affected" }, { "version": "2.4.17", "status": "affected" }]),
            ),
        ] {
            assert_eq!(json!(httpd_versions(text)), expected, "{text}");
        }
    }

    #[test]
    fn reads_apache_and_php() {
        let found = httpd(include_str!("../../fixtures/httpd.html")).unwrap();
        assert_eq!(
            found[0].affected[0].conditions,
            Some(json!({ "modules": ["mod_http2"] }))
        );
        assert!(found[0].published.is_some());

        let found = php(include_bytes!("../../fixtures/php.json")).unwrap();
        assert_eq!(
            found[0].affected[0].conditions,
            Some(json!({ "modules": ["ext-session"] }))
        );
        assert_eq!(versions(&found[0])[0]["lessThan"], "8.2.36");
        assert_eq!(
            found[1].affected[0].conditions, None,
            "the engine is not optional"
        );
    }

    #[test]
    fn php_ranges_stay_within_their_release_line() {
        for (text, from, end) in [
            ("< 8.3.32", "8.3.0", "8.3.32"),
            ("<8.2.34", "8.2.0", "8.2.34"),
            (">= 8.2.7, < 8.2.36", "8.2.7", "8.2.36"),
        ] {
            let entry = php_range(text).unwrap();
            assert_eq!(
                (&entry["version"], &entry["lessThan"]),
                (&json!(from), &json!(end))
            );
        }
        for text in [
            "8.3.6",
            "",
            "> 8.1.11, < 8.1.28",
            "8.1.0 - 8.1.28, 8.2.0 - 8.2.19",
        ] {
            assert_eq!(php_range(text), None, "{text}");
        }
    }

    #[test]
    fn a_changed_page_is_an_error_not_an_empty_list() {
        assert!(nginx("<html>New design!</html>").is_err());
        assert!(httpd("<html>New design!</html>").is_err());
        assert!(php(b"{}").is_err());
    }
}
