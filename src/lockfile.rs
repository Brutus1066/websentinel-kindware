//! `websentinel packages`: checks the libraries in a lock file against OSV.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

use crate::clock::Clock;
use crate::http::{Fetcher, Transport};
use crate::sources::osv::{self, Library};
use crate::storage::Storage;
use crate::text::clean;
use crate::version::Version;

const MALWARE: &str = "MALWARE";
const NPM: &str = "https://registry.npmjs.org/";
const PACKAGIST: &str = "https://packagist.org/downloads/";

#[derive(Debug, Default, PartialEq)]
pub struct Contents {
    pub libraries: Vec<Library>,
    /// From private registries, Git or folders. Their names are not sent.
    pub private: usize,
}

pub fn read(path: &Path) -> Result<Contents> {
    let shown = path.display();
    let text = std::fs::read_to_string(path).with_context(|| format!("cannot read {shown}"))?;
    let value: Value = serde_json::from_str(text.trim_start_matches('\u{feff}'))
        .with_context(|| format!("{shown} is not valid JSON"))?;
    parse(&value).with_context(|| format!("cannot use {shown}"))
}

fn parse(value: &Value) -> Result<Contents> {
    let mut found = BTreeSet::new();
    let mut private = 0;
    let text = |v: &Value, key: &str| v.get(key).and_then(Value::as_str).map(String::from);
    if let Some(packages) = value.get("packages").and_then(Value::as_object) {
        for (path, entry) in packages {
            // Keys without node_modules are the project itself and workspaces.
            let Some((_, name)) = path.rsplit_once("node_modules/") else {
                continue;
            };
            if entry.get("link") == Some(&Value::Bool(true)) {
                continue;
            }
            let public = text(entry, "resolved").is_some_and(|url| url.starts_with(NPM));
            // `name` is there when a package is installed under another name.
            let name = text(entry, "name").unwrap_or_else(|| name.to_string());
            match text(entry, "version") {
                Some(version) if public => {
                    found.insert(Library {
                        ecosystem: "npm",
                        name,
                        version,
                    });
                }
                _ => private += 1,
            }
        }
    } else if value.get("packages").is_some_and(Value::is_array) {
        for list in ["packages", "packages-dev"] {
            for entry in value
                .get(list)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let public = text(entry, "notification-url").as_deref() == Some(PACKAGIST);
                match (text(entry, "name"), text(entry, "version")) {
                    (Some(name), Some(version)) if public => {
                        let version = version.strip_prefix('v').unwrap_or(&version).to_string();
                        found.insert(Library {
                            ecosystem: "Packagist",
                            name,
                            version,
                        });
                    }
                    _ => private += 1,
                }
            }
        }
    } else if value.get("lockfileVersion").is_some() {
        bail!("it was written by npm 6 or older; run `npm install --package-lock-only` first");
    } else {
        bail!("only composer.lock and package-lock.json are supported");
    }
    Ok(Contents {
        libraries: found.into_iter().collect(),
        private,
    })
}

/// Returns whether any flaw was found.
pub fn check(
    contents: &Contents,
    transport: &dyn Transport,
    clock: &dyn Clock,
    store: Option<&Storage>,
    as_json: bool,
    out: &mut impl Write,
) -> Result<bool> {
    let fetcher = Fetcher::new(transport, clock, Duration::from_millis(50));
    let ids = osv::libraries(&fetcher, &contents.libraries)?;
    let mut records = BTreeMap::new();
    for id in ids.iter().flatten() {
        if !records.contains_key(id) {
            records.insert(id, osv::record(&fetcher, id)?);
        }
    }

    let mut rows = Vec::new();
    let mut vulnerable = 0;
    for (library, ids) in contents.libraries.iter().zip(&ids) {
        let before = rows.len();
        for record in ids.iter().filter_map(|id| records.get(id)) {
            if record.withdrawn.is_some() {
                continue;
            }
            let mut exploited = None;
            for cve in record.cves() {
                if let Some(store) = store {
                    exploited = exploited.or(store.exploited_since(cve)?);
                }
            }
            let malicious = record.id.starts_with("MAL-");
            let severity = match record.severity() {
                _ if malicious => MALWARE.into(),
                Some(severity) => severity.replace("MODERATE", "MEDIUM"),
                None => "UNSCORED".into(),
            };
            rows.push(Row {
                library,
                id: &record.id,
                cves: record.cves(),
                title: record.title(),
                fixed: record.fixed_after(&library.name, &library.version),
                severity,
                exploited,
            });
        }
        vulnerable += usize::from(rows.len() > before);
    }
    rows.sort_by_key(|r| (r.exploited.is_none(), r.rank(), r.library));

    if as_json {
        let document = json!({
            "schema_version": 1,
            "checked": contents.libraries.len(),
            "not_checked": contents.private,
            "findings": rows.iter().map(Row::json).collect::<Vec<_>>(),
        });
        writeln!(out, "{document:#}")?;
        return Ok(!rows.is_empty());
    }
    // `rows` is sorted by urgency, so this puts the worst library first.
    let mut groups: Vec<(&Library, Vec<&Row>)> = Vec::new();
    for row in &rows {
        match groups
            .iter_mut()
            .find(|(library, _)| *library == row.library)
        {
            Some((_, group)) => group.push(row),
            None => groups.push((row.library, vec![row])),
        }
    }
    for (library, group) in &groups {
        let version = clean(&library.version, 40);
        writeln!(out, "{} {version}", clean(&library.name, 100))?;
        writeln!(out, "  {}", advice(group))?;
        for row in group {
            writeln!(out, "  {:<8}  {}", row.severity, row.title)?;
            if let Some(date) = &row.exploited {
                writeln!(out, "            EXPLOITED, listed by CISA on {date}")?;
            }
            writeln!(out, "            https://osv.dev/vulnerability/{}", row.id)?;
        }
        writeln!(out)?;
    }
    writeln!(
        out,
        "{} libraries checked, {vulnerable} with known flaws.",
        contents.libraries.len()
    )?;
    if contents.private > 0 {
        writeln!(
            out,
            "Not checked: {}, because the file does not say they come from npm or Packagist.",
            contents.private
        )?;
    }
    if store.is_none() {
        writeln!(
            out,
            "Run `websentinel init` and `websentinel sync` to also see which are being exploited."
        )?;
    }
    Ok(!rows.is_empty())
}

fn advice(group: &[&Row]) -> String {
    if group.iter().any(|r| r.severity == MALWARE) {
        return "REMOVE IT, and change every password and key it could have read".into();
    }
    let fixes: Vec<_> = group
        .iter()
        .filter_map(|r| Version::parse(r.fixed.as_deref()?))
        .collect();
    match fixes.iter().max() {
        Some(target) if fixes.len() == group.len() => match group.len() {
            1 => format!("UPDATE to {target}, which fixes it"),
            all => format!("UPDATE to {target}, which fixes all {all}"),
        },
        Some(target) => format!(
            "UPDATE to {target}, which fixes {} of {}",
            fixes.len(),
            group.len()
        ),
        None => "no fixed release stated".into(),
    }
}

struct Row<'a> {
    library: &'a Library,
    id: &'a str,
    cves: Vec<&'a str>,
    title: String,
    severity: String,
    fixed: Option<String>,
    exploited: Option<String>,
}

impl Row<'_> {
    fn rank(&self) -> usize {
        let order = [MALWARE, "CRITICAL", "HIGH", "UNSCORED", "MEDIUM", "LOW"];
        order.iter().position(|s| *s == self.severity).unwrap_or(3)
    }

    fn json(&self) -> Value {
        json!({
            "ecosystem": self.library.ecosystem,
            "package": self.library.name,
            "version": self.library.version,
            "id": self.id,
            "cves": self.cves,
            "title": self.title,
            "severity": self.severity,
            "fixed_in": self.fixed,
            "known_exploited_since": self.exploited,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(contents: &Contents) -> Vec<String> {
        let all = contents.libraries.iter();
        all.map(|l| format!("{} {}", l.name, l.version)).collect()
    }

    #[test]
    fn npm_keeps_private_names_private() {
        let npm = |name: &str| format!("{NPM}{name}/-/x.tgz");
        let found = parse(&json!({ "lockfileVersion": 3, "packages": {
            "": { "name": "my-site", "version": "1.0.0" },
            "packages/tool": { "version": "1.0.0" },
            "node_modules/tool": { "link": true, "resolved": "packages/tool" },
            "node_modules/three": { "version": "0.120.0", "resolved": npm("three") },
            "node_modules/a/node_modules/three": { "version": "0.180.0", "resolved": npm("three") },
            "node_modules/alias": { "name": "@x/real", "version": "2.0.0", "resolved": npm("@x/real") },
            "node_modules/@us/secret": { "version": "1.0.0", "resolved": "https://npm.example.com/s.tgz" },
        } }))
        .unwrap();
        assert_eq!(
            names(&found),
            ["@x/real 2.0.0", "three 0.120.0", "three 0.180.0"]
        );
        assert_eq!(found.private, 1);
    }

    #[test]
    fn composer_includes_development_packages() {
        let found = parse(&json!({
            "packages": [
                { "name": "twig/twig", "version": "v3.0.0", "notification-url": PACKAGIST },
                { "name": "us/secret", "version": "1.0.0" }],
            "packages-dev": [
                { "name": "phpunit/phpunit", "version": "9.0.0", "notification-url": PACKAGIST }]
        }))
        .unwrap();
        assert_eq!(names(&found), ["phpunit/phpunit 9.0.0", "twig/twig 3.0.0"]);
        assert_eq!(found.private, 1);
    }

    #[test]
    fn other_files_are_refused() {
        assert!(parse(&json!({})).is_err());
        assert!(parse(&json!({ "lockfileVersion": 1, "dependencies": {} })).is_err());
    }
}
