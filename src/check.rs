//! `websentinel check`: which known flaws affect the versions you run.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::io::Write;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use jiff::{SignedDuration, Timestamp};
use serde::Serialize;
use serde_json::{Value, json};

use crate::assess::{self, Target, Verdict};
use crate::clock::{Clock, days};
use crate::config::{Config, Site, project_feed};
use crate::detect::{Build, Found};
use crate::distro::{Distribution, is_third_party};
use crate::domain::{Affected, Branch, Technology};
use crate::http::{Fetcher, Transport};
use crate::policy::{self, Severity};
use crate::reading;
use crate::sources::{
    lifecycle,
    osv::{self, State},
};
use crate::storage::{AdvisoryRow, Storage};
use crate::text::clean;
use crate::version::{Version, upstream};

/// The lowest EPSS estimate worth showing.
const NOTABLE: f64 = 0.1;
const NO_FIX: &str = "no fixed package yet";
/// Reasons a flaw is unclear until its record has been read.
const NO_VERSIONS: &str = "no version information yet";
/// Findings printed per list without `--all`.
const SHOWN: usize = 12;

/// What one check is about: a site from the settings, or this computer.
pub struct Subject {
    /// Empty for versions typed on the command line.
    pub name: String,
    os: Option<String>,
    unused: Vec<String>,
    items: Vec<Item>,
    /// Programs that are there but could not be read, and why.
    pub unreadable: Vec<String>,
}

/// One product, checked for mistakes but not yet for flaws.
struct Item {
    product: Technology,
    version: String,
    kind: Kind,
    places: Vec<String>,
    /// Installs the fixes, when it is known how it was installed.
    command: Option<String>,
    /// Who built it, when they may have added fixes that nobody can look up.
    patched_by: Option<String>,
}

enum Kind {
    Release(Version),
    /// Built by a distribution, which adds fixes of its own.
    Package {
        distribution: Distribution,
        name: String,
        release: Version,
    },
}

impl Subject {
    /// Works out how each version must be compared, or says what is wrong.
    pub fn from_site(site: &Site) -> Result<Self, String> {
        if let Some(os) = &site.os
            && !matches!(os.as_str(), "linux" | "windows")
        {
            return Err(format!("os must be linux or windows, not {os:?}"));
        }
        let distribution = match &site.distribution {
            Some(name) => Some(Distribution::parse(name).ok_or_else(|| {
                format!(
                    "distribution {name:?} is not supported; write it like debian-13, \
                     ubuntu-24.04, alpine-3.22, almalinux-9, rocky-9 or rhel-9"
                )
            })?),
            None => None,
        };
        if distribution.is_some() && site.os.as_deref() == Some("windows") {
            return Err("a Linux distribution cannot have os = \"windows\"".into());
        }
        if site.versions().is_empty() {
            return Err("give the version of php, apache-httpd or nginx".into());
        }
        let mut items = Vec::new();
        for (product, text) in site.versions() {
            items.push(item(product, text, distribution.as_ref())?);
        }
        let is_package = |i: &Item| matches!(i.kind, Kind::Package { .. });
        let os = match distribution.is_some() || items.iter().any(is_package) {
            true => Some("linux".into()),
            false => site.os.clone(),
        };
        Ok(Self {
            name: site.name.clone(),
            os,
            unused: site.unused.clone(),
            items,
            unreadable: Vec::new(),
        })
    }

    pub fn this_computer(found: &[Found], unused: &[String]) -> Self {
        let os = match std::env::consts::OS {
            os @ ("linux" | "windows") => Some(os.to_string()),
            _ => None,
        };
        let mut subject = Self {
            name: "This computer".into(),
            os,
            unused: unused.to_vec(),
            items: Vec::new(),
            unreadable: Vec::new(),
        };
        for found in found {
            let product = found.product;
            let mut patched_by = None;
            let mut command = None;
            let (version, kind) = match &found.build {
                Build::Release { version } => (version, release(product, version)),
                Build::Patched { version, by } => {
                    patched_by = Some(by.clone());
                    (version, release(product, version))
                }
                Build::Package {
                    distribution,
                    source,
                    version,
                    installed,
                } => {
                    command = Some(distribution.update_command(installed));
                    let kind = release(product, upstream(version)).map(|kind| match kind {
                        Kind::Release(release) => Kind::Package {
                            distribution: distribution.clone(),
                            name: source.clone(),
                            release,
                        },
                        package => package,
                    });
                    (version, kind)
                }
                Build::Unknown(why) => (why, Err(why.clone())),
            };
            match kind {
                Ok(kind) => subject.items.push(Item {
                    product,
                    version: version.clone(),
                    kind,
                    places: found.places.clone(),
                    command,
                    patched_by,
                }),
                Err(why) => subject.unreadable.push(format!(
                    "{} at {}: {why}",
                    product.key(),
                    found.places.join(", ")
                )),
            }
        }
        subject
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn products(&self) -> impl Iterator<Item = Technology> {
        self.items.iter().map(|i| i.product)
    }
}

/// A plain release number, complete enough to compare.
fn release(product: Technology, text: &str) -> Result<Kind, String> {
    let key = product.key();
    let version =
        Version::parse(text).ok_or_else(|| format!("{key}: {text:?} is not a version number"))?;
    if text.split('.').count() < 3 {
        let how = match product {
            Technology::Php => "php -v",
            Technology::ApacheHttpd => "httpd -v",
            Technology::Nginx => "nginx -v",
        };
        return Err(format!(
            "{key} {text}: give the full version, such as {text}.1; `{how}` prints it"
        ));
    }
    if product == Technology::ApacheHttpd && version.branch() != "2.4" {
        return Err(format!("{key} {text}: only Apache 2.4 can be checked"));
    }
    Ok(Kind::Release(version))
}

fn item(
    product: Technology,
    text: &str,
    distribution: Option<&Distribution>,
) -> Result<Item, String> {
    let read = reading::version(product, text);
    let text = read.version.as_str();
    let key = product.key();
    let number = upstream(text);
    let new = |kind, patched_by| Item {
        product,
        version: text.into(),
        kind,
        places: Vec::new(),
        command: None,
        patched_by,
    };
    if Version::parse(text).is_some() || !text.contains('-') {
        // A bare number from a distribution leaves out its fixes.
        return Ok(new(release(product, text)?, read.vendor));
    }
    let Kind::Release(version) =
        release(product, number).map_err(|_| format!("{key}: {text:?} is not a version number"))?
    else {
        return Err(format!("{key}: {text:?} is not a version number"));
    };
    if is_third_party(text) {
        return Err(format!(
            "{key} {text}: this package is not from the distribution itself; give just {number}"
        ));
    }
    let guessed = Distribution::from_package(text);
    let Some(distribution) = distribution.cloned().or(guessed) else {
        let example = match text {
            t if t.contains(".el") => "almalinux-9, rocky-9 or rhel-9",
            t if t.contains("ubuntu") => "ubuntu-24.04",
            t if t.rsplit('-').next().is_some_and(|r| r.starts_with('r')) => "alpine-3.22",
            _ => "debian-13",
        };
        return Err(format!(
            "{key} {text}: this is a package version, so also give the distribution, such as {example}"
        ));
    };
    let name = distribution.package(product, &version);
    let kind = Kind::Package {
        distribution,
        name,
        release: version,
    };
    Ok(new(kind, None))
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
    /// Program files or packages, when found on this computer.
    pub found_at: Vec<String>,
    /// Whether new flaws in it still get fixed.
    pub supported: bool,
    pub notes: Vec<String>,
    /// Installs the fixes, when there are any and it is known how.
    pub update_command: Option<String>,
    pub affected: Vec<Finding>,
    pub unclear: Vec<Finding>,
}

impl Checked {
    fn new(item: &Item) -> Self {
        Self {
            product: item.product.key(),
            version: clean(&item.version, 80),
            found_at: item.places.iter().map(|p| clean(p, 200)).collect(),
            supported: true,
            notes: Vec::new(),
            update_command: None,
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

    /// All of it, or the first thing that went wrong.
    pub fn subject(&self, subject: &Subject) -> Result<Vec<Checked>> {
        self.each(subject).into_iter().collect()
    }

    /// Every product on its own, so that one failure does not hide the rest.
    pub fn each(&self, subject: &Subject) -> Vec<Result<Checked>> {
        let items = subject.items.iter();
        items
            .map(|item| {
                self.item(subject, item)
                    .with_context(|| format!("{} {}", item.product.key(), clean(&item.version, 80)))
            })
            .collect()
    }

    fn item(&self, subject: &Subject, item: &Item) -> Result<Checked> {
        // Without these, silence would look like safety.
        for source in ["kev", "lifecycle"] {
            self.require(source)?;
        }
        let mut checked = match &item.kind {
            Kind::Release(version) => self.release(subject, item, version)?,
            Kind::Package {
                distribution,
                name,
                release,
            } => self.package(subject, item, distribution, name, release)?,
        };
        checked.affected.sort_by(urgency);
        checked.unclear.sort_by(urgency);
        Ok(checked)
    }

    fn require(&self, source: &str) -> Result<()> {
        let row = self.store.source(source)?;
        if row.last_success.is_some() {
            return Ok(());
        }
        match row.last_error {
            Some(why) => bail!("could not download the data from {source}: {why}"),
            None => {
                bail!("there is no data from {source} yet; turn it on and run `websentinel sync`")
            }
        }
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

    fn release(&self, subject: &Subject, item: &Item, version: &Version) -> Result<Checked> {
        let product = item.product;
        self.require(project_feed(product))?;
        let branches = self.store.branches(product)?;
        let mut checked = Checked::new(item);
        let verdicts = self.verdicts(subject, product, version, &branches);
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
        if let Some(by) = &item.patched_by {
            checked.notes.push(format!(
                "{} may have fixed some of these without changing this number; \
                 the full package version gives a better answer",
                clean(by, 60)
            ));
        }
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
        let after = self.verdicts(subject, product, &target, &branches);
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
        subject: &Subject,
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
            os: subject.os.as_deref(),
            unused: &subject.unused,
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
                    Verdict::Unclear(NO_VERSIONS)
                } else {
                    Verdict::Clear
                }
            })
            .collect()
    }

    fn package(
        &self,
        subject: &Subject,
        item: &Item,
        distribution: &Distribution,
        name: &str,
        release: &Version,
    ) -> Result<Checked> {
        let fetcher =
            Fetcher::new(self.transport, self.clock, Duration::from_millis(200)).urgent(true);
        let records = osv::package(&fetcher, &distribution.ecosystem(), name)?;
        let states = osv::states(&records, distribution, name, &item.version);
        let shown = distribution.name();
        if states.is_empty() && distribution.lists_every_flaw() {
            bail!(
                "OSV knows nothing about the package {name} in {shown}. \
                 Check the version and the distribution; this does not mean it is safe"
            );
        }
        let mut checked = Checked::new(item);
        self.distribution_support(&fetcher, distribution, &mut checked);
        let known: HashMap<_, _> = self
            .advisories
            .iter()
            .map(|(row, affected)| (row.id.as_str(), (row, affected)))
            .collect();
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
                Some((_, affected))
                    if assess::is_unused(affected, item.product, &subject.unused) =>
                {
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
                    if target.is_none_or(|t| distribution.compare(fix, t).is_gt()) {
                        target = Some(fix);
                    }
                }
                None => finding.note = Some(NO_FIX.into()),
            }
            checked.affected.push(finding);
        }
        if distribution.lists_every_flaw() {
            checked.notes.push(format!(
                "package {name} in {shown}, judged by the distribution's own records"
            ));
        } else {
            self.unmentioned(subject, item, distribution, release, &states, &mut checked)?;
            checked.notes.push(format!(
                "package {name} in {shown}, judged by the fixes {shown} published"
            ));
        }
        if let Some(target) = target {
            let target = clean(target, 80);
            checked.notes.push(match checked.affected.len() {
                1 if fixable == 1 => format!("UPDATE to {target}, which fixes it"),
                all if all == fixable => format!("UPDATE to {target}, which fixes all {all}"),
                all => format!("UPDATE to {target}, which fixes {fixable} of {all}"),
            });
            checked.update_command.clone_from(&item.command);
        }
        if unimportant > 0 {
            checked.notes.push(format!(
                "left out: {unimportant} that the distribution calls unimportant"
            ));
        }
        Ok(checked)
    }

    /// Flaws of the release that the distribution has not said anything
    /// about. Alpine ships the project's release as it is, so it has them.
    /// Red Hat picks its fixes and leaves out what does not apply, so only
    /// it could tell.
    fn unmentioned(
        &self,
        subject: &Subject,
        item: &Item,
        distribution: &Distribution,
        release: &Version,
        states: &BTreeMap<&str, (State, &osv::Record)>,
        checked: &mut Checked,
    ) -> Result<()> {
        let product = item.product;
        self.require(project_feed(product))?;
        let branches = self.store.branches(product)?;
        let verdicts = self.verdicts(subject, product, release, &branches);
        for ((row, affected), verdict) in self.advisories.iter().zip(&verdicts) {
            if states.contains_key(row.id.as_str()) {
                continue;
            }
            let parts = || assess::modules(affected, product);
            match verdict {
                Verdict::Clear => {}
                Verdict::Affected if distribution.is_rpm() => {
                    let note = format!("{} has published no fix", distribution.name());
                    let finding = self.finding(row, parts(), Some(note));
                    checked.unclear.push(finding);
                }
                Verdict::Affected => {
                    let finding = self.finding(row, parts(), Some(NO_FIX.into()));
                    checked.affected.push(finding);
                }
                Verdict::Unclear(why) => {
                    let finding = self.finding(row, parts(), Some((*why).to_string()));
                    checked.unclear.push(finding);
                }
            }
        }
        Ok(())
    }

    /// Packages get fixes for as long as the distribution does.
    fn distribution_support(
        &self,
        fetcher: &Fetcher,
        distribution: &Distribution,
        checked: &mut Checked,
    ) {
        let name = distribution.name();
        let answer = fetcher.get(&distribution.lifecycle_url(), &[]);
        let end = answer
            .ok()
            .and_then(|a| lifecycle::distribution(&a.body, &distribution.release));
        checked.notes.push(match end {
            None => format!("could not look up whether {name} still gets fixes"),
            Some(end) => {
                let now = self.clock.now();
                let (supported, mut note) =
                    support_ends(&name, end.supported, end.ends.as_deref(), now);
                checked.supported = supported;
                if let Some(paid) = end.extended.filter(|_| !supported) {
                    let _ = write!(note, ", except with extended support, until {paid}");
                }
                note
            }
        });
    }
}

/// The advisories a result depends on whose own records may say more.
pub fn listed(results: &[Checked]) -> HashSet<String> {
    let findings = results
        .iter()
        .flat_map(|c| c.affected.iter().chain(&c.unclear));
    findings.map(|f| f.id.clone()).collect()
}

/// Those worth a lookup at NVD: unclear although exploited or without any
/// versions, and affected ones that nobody else has scored.
pub fn worth_a_lookup(results: &[Checked]) -> HashSet<String> {
    let has_no_versions = |f: &&Finding| f.note.as_deref() == Some(NO_VERSIONS);
    let unclear = results
        .iter()
        .flat_map(|c| &c.unclear)
        .filter(|f| f.known_exploited_since.is_some() || has_no_versions(f));
    let unscored = results
        .iter()
        .flat_map(|c| &c.affected)
        .filter(|f| f.severity == Severity::Unscored);
    unclear.chain(unscored).map(|f| f.id.clone()).collect()
}

/// Whether a release line gets security fixes, and how to say so.
fn support(version: &Version, branch: Option<&Branch>, now: Timestamp) -> (bool, String) {
    let line = version.branch();
    let Some(branch) = branch else {
        let text = format!("{line} is not a known release line, so assume it gets no fixes");
        return (false, text);
    };
    support_ends(&line, branch.supported, branch.ends.as_deref(), now)
}

fn support_ends(line: &str, supported: bool, end: Option<&str>, now: Timestamp) -> (bool, String) {
    let Some(end) = end else {
        return match supported {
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
    if !supported || left.is_negative() {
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

pub fn print(results: &[Checked], all: bool, out: &mut impl Write) -> Result<()> {
    for checked in results {
        writeln!(out, "{} {}", checked.product, checked.version)?;
        if !checked.found_at.is_empty() {
            writeln!(out, "  found: {}", checked.found_at.join(", "))?;
        }
        for note in &checked.notes {
            writeln!(out, "  {note}")?;
        }
        if let Some(command) = &checked.update_command {
            writeln!(out, "  To update: {command}")?;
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

/// Adds colour to what `print` wrote: red for what cannot wait, green for
/// the way out.
pub fn paint(text: &str) -> String {
    const RED: &str = "\x1b[31m";
    const YELLOW: &str = "\x1b[33m";
    const GREEN: &str = "\x1b[32m";
    const BOLD: &str = "\x1b[1m";
    const DIM: &str = "\x1b[2m";
    const RESET: &str = "\x1b[0m";
    let mut painted = String::new();
    for line in text.lines() {
        let word = line.trim_start();
        let is_heading = line == word && !word.is_empty();
        let whole = match word {
            w if w.starts_with("NO SECURITY FIXES")
                || w.starts_with("NOT CHECKED")
                || w.starts_with("WARNING")
                || w.starts_with("EXPLOITED") =>
            {
                RED
            }
            w if w.starts_with("UPDATE")
                || w.starts_with("To update")
                || w.starts_with("No known flaw") =>
            {
                GREEN
            }
            w if w.starts_with("found: ") || w.starts_with("+ ") => DIM,
            w if w.starts_with("All sources") || w.starts_with("DEMO") => DIM,
            _ if is_heading => BOLD,
            _ => "",
        };
        // Only the rating in `CVE-2026-1  HIGH  8.8  title`.
        let rating = [("CRITICAL", RED), ("HIGH", YELLOW)]
            .into_iter()
            .filter(|_| word.starts_with("CVE-"))
            .find_map(|(name, colour)| Some((line.find(&format!(" {name} "))? + 1, name, colour)));
        if let Some((at, name, colour)) = rating.filter(|(at, ..)| *at < 24) {
            let (before, after) = (&line[..at], &line[at + name.len()..]);
            let _ = writeln!(painted, "{before}{colour}{name}{RESET}{after}");
        } else if whole.is_empty() {
            let _ = writeln!(painted, "{line}");
        } else {
            let _ = writeln!(painted, "{whole}{line}{RESET}");
        }
    }
    painted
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

pub fn to_json(subject: &Subject, results: &[Checked], not_checked: &[String]) -> Value {
    let name = (!subject.name.is_empty()).then_some(&subject.name);
    json!({ "site": name, "results": results, "not_checked": not_checked })
}

/// The same results in the shape all Kindware tools share.
pub fn findings(subject: &Subject, results: &[Checked]) -> Vec<kindware_core::Finding> {
    use kindware_core::Severity as Level;
    let mut all = Vec::new();
    for checked in results {
        let about = match subject.name.as_str() {
            "" => format!("{} {}", checked.product, checked.version),
            name => format!(
                "{}: {} {}",
                clean(name, 80),
                checked.product,
                checked.version
            ),
        };
        let mut add = |level, kind, detail: String, id: &str| {
            let finding = kindware_core::Finding::new(level, kind, about.clone(), detail);
            all.push(finding.distinguished_by(id));
        };
        if !checked.supported {
            let note = checked.notes.iter().find(|n| !n.starts_with("UPDATE"));
            add(
                Level::High,
                "unsupported-release",
                note.cloned().unwrap_or_default(),
                "",
            );
        }
        for f in &checked.affected {
            let level = match f.severity {
                _ if f.known_exploited_since.is_some() => Level::High,
                Severity::Critical | Severity::High => Level::High,
                Severity::Medium | Severity::Unscored => Level::Medium,
                Severity::Low | Severity::Withdrawn => Level::Low,
            };
            let kind = match f.known_exploited_since {
                Some(_) => "exploited-flaw",
                None => "known-flaw",
            };
            add(level, kind, format!("{}: {}", f.id, f.title), &f.id);
        }
        for f in &checked.unclear {
            let why = f.note.as_deref().unwrap_or("unclear");
            let detail = format!("{}: {} ({why})", f.id, f.title);
            add(Level::Info, "unclear-flaw", detail, &f.id);
        }
    }
    all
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
            Subject::from_site(&site).map(|s| matches!(s.items[0].kind, Kind::Package { .. }))
        };
        for (version, distribution, expected) in [
            ("1.30.7", None, false),
            ("1.30.7", Some("debian-13"), false),
            ("1.26.3-3+deb13u1", Some("debian-13"), true),
            ("2.4.62-1~deb12u2", Some("debian-12"), true),
            ("1.24.0-2ubuntu7.3", Some("ubuntu-24.04"), true),
            ("1.28.0-r3", Some("alpine-3.22"), true),
            ("1.20.1-22.el9_6.3", Some("Rocky 9"), true),
            // Says itself where it is from.
            ("1.26.3-3+deb13u1", None, true),
            // As programs print it.
            ("nginx/1.26.3", None, false),
        ] {
            assert_eq!(is_package(version, distribution), Ok(expected), "{version}");
        }
        for (version, distribution, hint) in [
            ("1.24.0-2ubuntu7.3", None, "such as ubuntu-24.04"),
            ("1.20.1-22.el9_6.3", None, "rhel-9"),
            ("1.28.0-r3", None, "such as alpine-3.22"),
            (
                "1.28.0-1+ubuntu24.04.1+deb.sury.org+1",
                Some("ubuntu-24.04"),
                "give just 1.28.0",
            ),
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
    fn colours_change_nothing_but_the_colour() {
        let text = "php 8.2.34\n  UPDATE to 8.2.36, which fixes it\n\n  \
                    CVE-1900-0001    CRITICAL  9.8  Not HIGH here\n";
        let painted = paint(text);
        assert!(painted.contains("\x1b[31mCRITICAL\x1b[0m  9.8  Not HIGH here\n"));
        assert!(painted.starts_with("\x1b[1mphp 8.2.34\x1b[0m\n\x1b[32m  UPDATE"));
        let mut plain = painted;
        for code in [
            "\x1b[31m", "\x1b[32m", "\x1b[33m", "\x1b[1m", "\x1b[2m", "\x1b[0m",
        ] {
            plain = plain.replace(code, "");
        }
        assert_eq!(plain, text);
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
