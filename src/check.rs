//! `websentinel check`: which known flaws affect the versions you run.

use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::time::Duration;

use anyhow::{Result, bail};
use jiff::{SignedDuration, Timestamp};
use serde::Serialize;
use serde_json::{Value, json};

use crate::assess::{self, Target, Verdict};
use crate::clock::{Clock, days};
use crate::config::{Config, Site, project_feed};
use crate::domain::{Affected, Branch, Technology};
use crate::http::{Fetcher, Transport};
use crate::policy::{self, Severity};
use crate::sources::osv::{self, State};
use crate::storage::{AdvisoryRow, Storage};
use crate::text::clean;
use crate::version::{Version, compare_packages, upstream};

/// The lowest EPSS estimate worth showing.
const NOTABLE: f64 = 0.1;
const NO_FIX: &str = "no fixed package yet";
/// Findings printed per list without `--all`.
const SHOWN: usize = 12;

/// One product of a site, checked for mistakes but not yet for flaws.
pub struct Item {
    product: Technology,
    version: String,
    kind: Kind,
}

enum Kind {
    Release(Version),
    /// Built by a distribution, which adds fixes of its own.
    Package {
        ecosystem: String,
        name: String,
    },
}

/// Works out how each version must be compared, or says what is wrong.
pub fn plan(site: &Site) -> Result<Vec<Item>, String> {
    if let Some(os) = &site.os
        && !matches!(os.as_str(), "linux" | "windows")
    {
        return Err(format!("os must be linux or windows, not {os:?}"));
    }
    let ecosystem = match &site.distribution {
        Some(name) => Some(osv::ecosystem(name).ok_or_else(|| {
            format!(
                "distribution {name:?} is not supported; write it like debian-13 or ubuntu-24.04"
            )
        })?),
        None => None,
    };
    if ecosystem.is_some() && site.os.as_deref() == Some("windows") {
        return Err("a Linux distribution cannot have os = \"windows\"".into());
    }
    if site.versions().is_empty() {
        return Err("give the version of php, apache-httpd or nginx".into());
    }
    let mut items = Vec::new();
    for (product, text) in site.versions() {
        let text = text.trim();
        let key = product.key();
        let release = upstream(text);
        let kind = if let Some(version) = Version::parse(text) {
            if text.split('.').count() < 3 {
                return Err(format!(
                    "{key} {text}: give the full version, such as {text}.1"
                ));
            }
            if product == Technology::ApacheHttpd && version.branch() != "2.4" {
                return Err(format!("{key} {text}: only Apache 2.4 can be checked"));
            }
            Kind::Release(version)
        } else if Version::parse(release).is_none() || !text.contains('-') {
            return Err(format!("{key}: {text:?} is not a version number"));
        } else if is_third_party(text) {
            return Err(format!(
                "{key} {text}: this package is not from the distribution itself; give just {release}"
            ));
        } else if let Some(ecosystem) = &ecosystem {
            let name = match product {
                Technology::Php => {
                    let branch = Version::parse(release).map(|v| v.branch());
                    format!("php{}", branch.unwrap_or_default())
                }
                Technology::ApacheHttpd => "apache2".into(),
                Technology::Nginx => "nginx".into(),
            };
            Kind::Package {
                ecosystem: ecosystem.clone(),
                name,
            }
        } else {
            return Err(format!(
                "{key} {text}: this is a package version, so also give the distribution, such as debian-13"
            ));
        };
        items.push(Item {
            product,
            version: text.into(),
            kind,
        });
    }
    Ok(items)
}

/// nginx.org's own packages end in `~trixie`, and the Sury PHP ones in
/// `.gbp...`. Distribution packages have a number or `deb13u1` after the `~`.
fn is_third_party(version: &str) -> bool {
    let known = ["deb", "rc", "beta", "alpha", "ubuntu"];
    version.contains(".gbp")
        || version.split('~').skip(1).any(|part| {
            part.starts_with(|c: char| c.is_ascii_alphabetic())
                && !known.iter().any(|k| part.starts_with(k))
        })
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub score: Option<f64>,
    pub known_exploited_since: Option<String>,
    /// EPSS: chance of exploitation in the next 30 days, 0 to 1.
    pub epss: Option<f64>,
    /// Passes the configured policy.
    pub included: bool,
    /// Modules or extensions the flaw is limited to.
    pub parts: Vec<String>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Checked {
    pub product: &'static str,
    pub version: String,
    /// Whether new flaws in it still get fixed.
    pub supported: bool,
    pub notes: Vec<String>,
    pub affected: Vec<Finding>,
    pub unclear: Vec<Finding>,
}

impl Checked {
    fn new(item: &Item) -> Self {
        Self {
            product: item.product.key(),
            version: clean(&item.version, 80),
            supported: true,
            notes: Vec::new(),
            affected: Vec::new(),
            unclear: Vec::new(),
        }
    }
}

pub struct Checker<'a> {
    config: &'a Config,
    store: &'a Storage,
    transport: &'a dyn Transport,
    clock: &'a dyn Clock,
    advisories: Vec<(AdvisoryRow, Vec<Affected>)>,
}

impl<'a> Checker<'a> {
    pub fn new(
        config: &'a Config,
        store: &'a Storage,
        transport: &'a dyn Transport,
        clock: &'a dyn Clock,
    ) -> Result<Self> {
        let mut advisories = Vec::new();
        for row in store.advisories()? {
            if row.rejected {
                continue;
            }
            if let Some(details) = store.details(&row.id)? {
                advisories.push((row, details.affected));
            }
        }
        Ok(Self {
            config,
            store,
            transport,
            clock,
            advisories,
        })
    }

    pub fn site(&self, site: &Site) -> Result<Vec<Checked>> {
        // Without these, silence would look like safety.
        for source in ["kev", "lifecycle"] {
            self.require(source)?;
        }
        let mut results = Vec::new();
        for item in plan(site).map_err(anyhow::Error::msg)? {
            let mut checked = match &item.kind {
                Kind::Release(version) => self.release(site, &item, version)?,
                Kind::Package { ecosystem, name } => self.package(site, &item, ecosystem, name)?,
            };
            checked.affected.sort_by(urgency);
            checked.unclear.sort_by(urgency);
            results.push(checked);
        }
        Ok(results)
    }

    fn require(&self, source: &str) -> Result<()> {
        if self.store.source(source)?.last_success.is_none() {
            bail!("there is no data from {source} yet; turn it on and run `websentinel sync`");
        }
        Ok(())
    }

    fn finding(&self, row: &AdvisoryRow, parts: Vec<String>, note: Option<String>) -> Finding {
        let exploited = row.kev_added.is_some();
        let verdict = policy::evaluate(&row.scores, exploited, false, &self.config.policy);
        Finding {
            id: row.id.clone(),
            title: row.title.clone(),
            severity: verdict.severity,
            score: verdict.score,
            known_exploited_since: row.kev_added.clone(),
            epss: row.likelihood,
            included: verdict.included,
            parts,
            note,
        }
    }

    fn release(&self, site: &Site, item: &Item, version: &Version) -> Result<Checked> {
        let product = item.product;
        self.require(project_feed(product))?;
        let branches = self.store.branches(product)?;
        let mut checked = Checked::new(item);
        let verdicts = self.verdicts(site, product, version, &branches);
        for ((row, affected), verdict) in self.advisories.iter().zip(&verdicts) {
            let parts = || assess::modules(affected, product);
            match verdict {
                Verdict::Clear => {}
                Verdict::Affected => checked.affected.push(self.finding(row, parts(), None)),
                Verdict::Unclear(why) => {
                    let note = Some((*why).to_string());
                    checked.unclear.push(self.finding(row, parts(), note));
                }
            }
        }

        let own = branches.iter().find(|b| b.name == version.branch());
        let (supported, note) = support(version, own, self.clock.now());
        checked.supported = supported;
        checked.notes.push(note);
        if product == Technology::Php && Version::parse("8.2").is_some_and(|v| *version < v) {
            checked.notes.push(
                "PHP's own list starts in 2023, so older flaws may be missing from this check"
                    .into(),
            );
        }

        // Stay on the same line while it is supported, otherwise take the
        // smallest step up to one that is.
        let newest = |b: &Branch| Version::parse(&b.latest);
        let target = match own.filter(|b| b.supported) {
            Some(own) => newest(own),
            None => branches
                .iter()
                .filter(|b| b.supported)
                .filter_map(newest)
                .filter(|v| v > version)
                .min(),
        };
        let Some(target) = target else {
            return Ok(checked);
        };
        if *version >= target {
            checked.notes.push(if *version == target {
                "this is the newest release of its line".into()
            } else {
                format!("newer than {target}, the newest release known here")
            });
            return Ok(checked);
        }
        // Rather than trusting "fixed in" claims, judge that release the same
        // way and see what is left.
        let after = self.verdicts(site, product, &target, &branches);
        let is_fixed = |(now, then): &(&Verdict, &Verdict)| {
            **now == Verdict::Affected && **then == Verdict::Clear
        };
        let fixed = verdicts.iter().zip(&after).filter(is_fixed).count();
        checked.notes.push(match checked.affected.len() {
            0 => format!("the release to move to is {target}"),
            1 if fixed == 1 => format!("UPDATE to {target}, which fixes it"),
            all if all == fixed => format!("UPDATE to {target}, which fixes all {all}"),
            all => format!("UPDATE to {target}, which fixes {fixed} of {all}"),
        });
        Ok(checked)
    }

    fn verdicts(
        &self,
        site: &Site,
        product: Technology,
        version: &Version,
        branches: &[Branch],
    ) -> Vec<Verdict> {
        let ended = match branches.iter().find(|b| b.name == version.branch()) {
            Some(b) if b.supported => None,
            Some(b) => Some(b.ends.as_deref().unwrap_or("")),
            // Not listed at all. Treat it as abandoned from the start.
            None => Some(""),
        };
        let target = Target {
            product,
            version,
            os: match site.distribution {
                Some(_) => Some("linux"),
                None => site.os.as_deref(),
            },
            unused: &site.unused,
            ended,
            line_started: branches
                .iter()
                .find(|b| b.name == version.branch())
                .and_then(|b| b.starts.as_deref()),
            has_project_list: true,
        };
        self.advisories
            .iter()
            .map(|(row, affected)| {
                if affected.iter().any(|a| a.product == product) {
                    assess::assess(affected, row.published.as_deref(), &target)
                } else if row.technologies.iter().any(|t| t == product.key()) {
                    Verdict::Unclear("no version information yet")
                } else {
                    Verdict::Clear
                }
            })
            .collect()
    }

    fn package(&self, site: &Site, item: &Item, ecosystem: &str, name: &str) -> Result<Checked> {
        let fetcher = Fetcher::new(self.transport, self.clock, Duration::from_millis(200));
        let records = osv::package(&fetcher, ecosystem, name)?;
        let states = osv::states(&records, ecosystem, name, &item.version);
        if states.is_empty() {
            bail!(
                "OSV knows nothing about the package {name} in {ecosystem}. \
                 Check the version and the distribution; this does not mean it is safe"
            );
        }
        let known: HashMap<_, _> = self
            .advisories
            .iter()
            .map(|(row, affected)| (row.id.as_str(), (row, affected)))
            .collect();
        let mut checked = Checked::new(item);
        let (mut unimportant, mut fixable) = (0, 0);
        let mut target: Option<&str> = None;
        for (cve, (state, record)) in &states {
            let fix = match state {
                State::Fixed => continue,
                State::Unimportant => {
                    unimportant += 1;
                    continue;
                }
                State::Affected(fix) => *fix,
                State::Unclear => None,
            };
            let mut finding = match known.get(cve) {
                Some((_, affected)) if assess::is_unused(affected, item.product, &site.unused) => {
                    continue;
                }
                Some((row, affected)) => {
                    self.finding(row, assess::modules(affected, item.product), None)
                }
                None => {
                    let row = AdvisoryRow {
                        id: cve.to_string(),
                        title: record.title(),
                        rejected: false,
                        published: None,
                        updated: None,
                        technologies: Vec::new(),
                        kev_added: self.store.exploited_since(cve)?,
                        likelihood: None,
                        scores: Vec::new(),
                    };
                    self.finding(&row, Vec::new(), None)
                }
            };
            if *state == State::Unclear {
                finding.note = Some("the distribution does not state versions".into());
                checked.unclear.push(finding);
                continue;
            }
            match fix {
                Some(fix) => {
                    fixable += 1;
                    if target.is_none_or(|t| compare_packages(fix, t).is_gt()) {
                        target = Some(fix);
                    }
                }
                None => finding.note = Some(NO_FIX.into()),
            }
            checked.affected.push(finding);
        }
        checked.notes.push(format!(
            "package {name} in {ecosystem}, judged by the distribution's own fixes"
        ));
        if let Some(target) = target {
            let target = clean(target, 80);
            checked.notes.push(match checked.affected.len() {
                all if all == fixable => format!("UPDATE to {target}, which fixes all {all}"),
                all => format!("UPDATE to {target}, which fixes {fixable} of {all}"),
            });
        }
        if unimportant > 0 {
            checked.notes.push(format!(
                "left out: {unimportant} that the distribution calls unimportant"
            ));
        }
        Ok(checked)
    }
}

/// Whether a release line gets security fixes, and how to say so.
fn support(version: &Version, branch: Option<&Branch>, now: Timestamp) -> (bool, String) {
    let line = version.branch();
    let Some(branch) = branch else {
        let text = format!("{line} is not a known release line, so assume it gets no fixes");
        return (false, text);
    };
    let Some(end) = branch.ends.as_deref() else {
        return match branch.supported {
            true => (true, format!("{line} still gets security fixes")),
            false => (false, format!("NO SECURITY FIXES for {line} any more")),
        };
    };
    // The end date itself is still covered. An unreadable one counts as over.
    let left = format!("{end}T00:00:00Z")
        .parse::<Timestamp>()
        .map_or(SignedDuration::MIN, |end| {
            (end + days(1)).duration_since(now)
        });
    if !branch.supported || left.is_negative() {
        (false, format!("NO SECURITY FIXES for {line} since {end}"))
    } else if left <= days(180) {
        let left = left.as_hours() / 24;
        let text = format!("{line} gets security fixes until {end}, {left} more days");
        (true, text)
    } else {
        (true, format!("{line} gets security fixes until {end}"))
    }
}

/// Exploited first, then by severity, then by how likely exploitation is.
fn urgency(a: &Finding, b: &Finding) -> std::cmp::Ordering {
    let level = |f: &Finding| match f.severity {
        Severity::Critical => 4,
        Severity::High => 3,
        Severity::Unscored => 2,
        Severity::Medium => 1,
        Severity::Low | Severity::Withdrawn => 0,
    };
    // Below that the estimates are too close together to mean much.
    let chance = |f: &Finding| f.epss.filter(|c| *c >= NOTABLE).unwrap_or(0.0);
    (b.known_exploited_since.is_some(), level(b))
        .cmp(&(a.known_exploited_since.is_some(), level(a)))
        .then(chance(b).total_cmp(&chance(a)))
        .then(b.score.unwrap_or(0.0).total_cmp(&a.score.unwrap_or(0.0)))
        .then(b.id.cmp(&a.id))
}

pub fn print(site: &Site, results: &[Checked], all: bool, out: &mut impl Write) -> Result<()> {
    if !site.name.is_empty() {
        writeln!(out, "== {} ==\n", clean(&site.name, 80))?;
    }
    for checked in results {
        writeln!(out, "{} {}", checked.product, checked.version)?;
        for note in &checked.notes {
            writeln!(out, "  {note}")?;
        }
        match checked.affected.len() {
            0 => writeln!(out, "  No known flaw affects it")?,
            count => {
                let exploited = checked.affected.iter();
                let exploited = exploited.filter(|f| f.known_exploited_since.is_some());
                let flaws = if count == 1 { "flaw" } else { "flaws" };
                writeln!(
                    out,
                    "  {count} known {flaws}, {} with confirmed exploitation\n",
                    exploited.count()
                )?;
                list(&checked.affected, all, out)?;
            }
        }
        if !checked.unclear.is_empty() {
            let mut reasons: Vec<&str> = Vec::new();
            for reason in checked.unclear.iter().filter_map(|f| f.note.as_deref()) {
                if !reasons.contains(&reason) {
                    reasons.push(reason);
                }
            }
            writeln!(
                out,
                "
  Unclear, so look yourself: {} ({})",
                checked.unclear.len(),
                reasons.join("; ")
            )?;
            list(&checked.unclear, all, out)?;
        }
        let mut parts: BTreeMap<&str, usize> = BTreeMap::new();
        for part in checked.affected.iter().flat_map(|f| &f.parts) {
            if !can_be_turned_off(part) {
                continue;
            }
            *parts.entry(part).or_default() += 1;
        }
        if !parts.is_empty() {
            let mut parts: Vec<_> = parts.into_iter().collect();
            parts.sort_by_key(|(name, count)| (std::cmp::Reverse(*count), *name));
            let parts: Vec<_> = parts.iter().map(|(n, c)| format!("{n} ({c})")).collect();
            writeln!(out, "\n  Parts with flaws: {}", parts.join(", "))?;
            writeln!(
                out,
                "  If you do not use one, turn it off. Its undiscovered flaws go with it."
            )?;
        }
        writeln!(out)?;
    }
    Ok(())
}

/// Leaves out what is always built in, and names that are only a description.
fn can_be_turned_off(part: &str) -> bool {
    let built_in = [
        "ext-standard",
        "ext-date",
        "ext-hash",
        "ext-json",
        "ext-pcre",
        "ext-random",
        "ext-reflection",
        "ext-spl",
        "ext-uri",
        "ngx_http_core_module",
        "ngx_http_write_filter_module",
    ];
    let is_module = ["ext-", "mod_", "ngx_"].iter().any(|p| part.starts_with(p));
    is_module && !part.contains(' ') && !built_in.contains(&part)
}

fn list(findings: &[Finding], all: bool, out: &mut impl Write) -> Result<()> {
    let mut hidden = 0;
    for (index, f) in findings.iter().enumerate() {
        // Sorted by urgency, so these are the least urgent ones.
        if !all && (!f.included || index >= SHOWN) {
            hidden += 1;
            continue;
        }
        writeln!(
            out,
            "  {:<16} {:<8} {:>4}  {}",
            f.id,
            f.severity.label(),
            f.score.map_or("?".into(), |s| format!("{s:.1}")),
            clean(&f.title, 90)
        )?;
        let mut extra = Vec::new();
        if let Some(date) = &f.known_exploited_since {
            extra.push(format!("EXPLOITED, listed by CISA on {date}"));
        }
        let chance = f.epss.filter(|c| *c >= NOTABLE);
        if let (Some(chance), None) = (chance, &f.known_exploited_since) {
            let percent = chance * 100.0;
            extra.push(format!("{percent:.0}% chance of exploitation in 30 days"));
        }
        if f.note.as_deref() == Some(NO_FIX) {
            extra.push(NO_FIX.into());
        }
        if !extra.is_empty() {
            writeln!(out, "{:34}{}", "", extra.join("; "))?;
        }
    }
    if hidden > 0 {
        writeln!(out, "  + {hidden} less urgent, shown with --all")?;
    }
    Ok(())
}

pub fn to_json(site: &Site, results: &[Checked]) -> Value {
    let name = (!site.name.is_empty()).then_some(&site.name);
    json!({ "site": name, "results": results })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tells_releases_and_packages_apart() {
        let is_package = |version: &str, distribution: Option<&str>| {
            let site = Site {
                nginx: Some(version.into()),
                distribution: distribution.map(String::from),
                ..Site::default()
            };
            plan(&site).map(|items| matches!(items[0].kind, Kind::Package { .. }))
        };
        for (version, distribution, expected) in [
            ("1.30.7", None, false),
            ("1.30.7", Some("debian-13"), false),
            ("1.26.3-3+deb13u1", Some("debian-13"), true),
            ("2.4.62-1~deb12u2", Some("debian-12"), true),
            ("1.24.0-2ubuntu7.3", Some("ubuntu-24.04"), true),
        ] {
            assert_eq!(is_package(version, distribution), Ok(expected), "{version}");
        }
        for (version, distribution, hint) in [
            ("1.26.3-3+deb13u1", None, "also give the distribution"),
            ("1.30.7-1~trixie", Some("debian-13"), "give just 1.30.7"),
            (
                "8.4.28-1+0~20261120.1+debian13~1.gbpabc",
                Some("debian-13"),
                "give just 8.4.28",
            ),
            ("1.30", None, "full version"),
            ("latest", None, "not a version number"),
            ("1.30.7", Some("arch"), "not supported"),
        ] {
            let error = is_package(version, distribution).unwrap_err();
            assert!(error.contains(hint), "{version}: {error}");
        }
    }

    #[test]
    fn support_is_judged_by_date_as_well() {
        let now = "2026-12-07T12:00:00Z".parse().unwrap();
        let version = Version::parse("8.2.36").unwrap();
        let text = |supported, ends: &str| {
            let branch = Branch {
                name: "8.2".into(),
                latest: "8.2.36".into(),
                supported,
                starts: None,
                ends: Some(ends.into()),
            };
            support(&version, Some(&branch), now).1
        };
        assert!(text(true, "2026-12-31").contains("24 more days"));
        assert!(text(true, "2029-12-31").ends_with("until 2029-12-31"));
        assert!(text(false, "2025-12-31").starts_with("NO SECURITY FIXES"));
        // Downloaded before the end date, read after it.
        assert!(text(true, "2026-12-01").starts_with("NO SECURITY FIXES"));
        assert!(
            support(&version, None, now)
                .1
                .contains("assume it gets no fixes")
        );
    }
}
