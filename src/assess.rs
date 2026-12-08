//! Decides whether a flaw affects a given version. Pure, and three-valued:
//! when the facts do not settle it, the answer is "unclear", never "safe".

use serde_json::Value;

use crate::domain::{Affected, Basis, Technology};
use crate::policy::CISA_ADP;
use crate::sources::vendor;
use crate::version::Version;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Affected,
    Clear,
    Unclear(&'static str),
}

pub struct Target<'a> {
    pub product: Technology,
    pub version: &'a Version,
    /// `linux` or `windows`, when known.
    pub os: Option<&'a str>,
    /// Modules and extensions the owner says are not in use.
    pub unused: &'a [String],
    /// When this release line stopped getting fixes, if it has.
    pub ended: Option<&'a str>,
    /// The day this release line first came out.
    pub line_started: Option<&'a str>,
    /// We hold the project's own full list of flaws.
    pub has_project_list: bool,
}

pub fn assess(affected: &[Affected], published: Option<&str>, target: &Target) -> Verdict {
    let statements: Vec<_> = affected
        .iter()
        .filter(|a| a.product == target.product)
        .collect();

    if is_unused(affected, target.product, target.unused) {
        return Verdict::Clear;
    }

    // Whoever is closest to the code decides; the others only fill gaps.
    let on_project_list = statements.iter().any(|a| rank(a) == 0);
    let mut answer = Answer::Unknown;
    for level in 0..=3 {
        let here: Vec<_> = statements
            .iter()
            .filter(|a| rank(a) == level)
            .map(|a| ask(a, target))
            .collect();
        answer = if here.contains(&Answer::Yes) {
            Answer::Yes
        } else if here.is_empty() || here.contains(&Answer::Unknown) {
            Answer::Unknown
        } else {
            Answer::No
        };
        // PHP's list leaves out lines it no longer looks after. The CVE record
        // sometimes still says they are affected.
        let is_left_out = level == 0
            && answer == Answer::No
            && target.product == Technology::Php
            && !statements
                .iter()
                .any(|a| rank(a) == 0 && names_line(a, &target.version.branch()));
        if is_left_out {
            let says_yes = |a: &&&Affected| rank(a) == 1 && ask(a, target) == Answer::Yes;
            if statements.iter().any(|a| says_yes(&a)) {
                answer = Answer::Yes;
            }
        }
        if answer != Answer::Unknown {
            break;
        }
    }

    if answer == Answer::Unknown && is_newer_than_the_flaw(&statements, published, target) {
        answer = Answer::No;
    }

    match answer {
        // The Apache and nginx lists are complete, so a flaw missing from
        // them is usually in somebody else's module. PHP's starts in 2022.
        Answer::Yes
            if target.product != Technology::Php && target.has_project_list && !on_project_list =>
        {
            Verdict::Unclear("not on the project's own list, perhaps a third-party module")
        }
        Answer::Yes => Verdict::Affected,
        // PHP lists affected lines one by one, and stops looking at old ones.
        Answer::No
            if target.product == Technology::Php
                && target
                    .ended
                    .is_some_and(|end| published.is_none_or(|p| p > end)) =>
        {
            Verdict::Unclear("PHP no longer checks this version")
        }
        Answer::No => Verdict::Clear,
        Answer::Unknown => Verdict::Unclear("the sources do not state versions clearly"),
    }
}

/// Whether the flaw is only in parts the owner does not use.
pub fn is_unused(affected: &[Affected], product: Technology, unused: &[String]) -> bool {
    let modules = modules(affected, product);
    !modules.is_empty()
        && modules
            .iter()
            .all(|m| unused.iter().any(|u| u.eq_ignore_ascii_case(m)))
}

/// The optional parts a flaw is limited to, from the best source naming any.
pub fn modules(affected: &[Affected], product: Technology) -> Vec<String> {
    for level in 0..=2 {
        let mut found: Vec<String> = Vec::new();
        for a in affected {
            if a.product != product || rank(a) != level {
                continue;
            }
            let names = strings(a, "modules");
            // One statement without a module means the flaw is not limited.
            if names.is_empty() || names.contains(&"engine") {
                found.clear();
                break;
            }
            for name in names {
                if !found.iter().any(|f| f == name) {
                    found.push(name.to_string());
                }
            }
        }
        if !found.is_empty() {
            return found;
        }
    }
    Vec::new()
}

/// How close the issuer is to the code: the project, the CVE issuer, CISA,
/// then NVD.
pub fn rank(a: &Affected) -> u8 {
    match a.basis {
        Basis::Cpe => 3,
        Basis::Vendor if vendor::PROJECTS.contains(&a.issuer.as_str()) => 0,
        Basis::Vendor if a.issuer == CISA_ADP => 2,
        Basis::Vendor => 1,
    }
}

/// PHP 8.4 came out after a flaw that was fixed in 8.1, 8.2 and 8.3, so it
/// had the fix from its first day, although no record says so. This needs a
/// stated fix in the newest line named, and no statement that could reach
/// further.
fn is_newer_than_the_flaw(
    statements: &[&Affected],
    published: Option<&str>,
    target: &Target,
) -> bool {
    let is_later = published
        .and_then(|p| p.get(..10))
        .zip(target.line_started)
        .is_some_and(|(published, started)| started > published);
    if target.product != Technology::Php || !is_later {
        return false;
    }
    let line = |v: &Version| Version::parse(&v.branch());
    let own = line(target.version);
    // The newest line with a fix, and the newest line named at all.
    let (mut fixed, mut named) = (None, None);
    for statement in statements {
        let raw = statement.range.get("versions").and_then(Value::as_array);
        for entry in raw.map(Vec::as_slice).unwrap_or_default() {
            let end = match Entry::read(entry) {
                Some(e) if !e.affected => continue,
                Some(e) => match (e.high, e.low) {
                    (High::Below(end), _) => {
                        fixed = fixed.max(line(&end));
                        Some(end)
                    }
                    (High::UpTo(end) | High::Within(end), _) => Some(end),
                    (High::Exactly, low) => low,
                    (High::Open, _) => None,
                },
                None => last_stated(entry),
            };
            match end.as_ref().and_then(line) {
                Some(end) => named = named.max(Some(end)),
                None => return false,
            }
        }
    }
    fixed.is_some() && fixed == named && named < own
}

/// The newest release in a text kept as `(stated as: ...)`: single releases,
/// `8.3.0 - 8.3.7`, or `> 8.1.11, < 8.1.28`. Nothing for a range without an
/// end, or for anything else.
fn last_stated(entry: &Value) -> Option<Version> {
    let text = entry.get("version")?.as_str()?;
    let text = text.strip_prefix("(stated as: ")?.strip_suffix(')')?;
    let mut parts = text.split(',').map(str::trim);
    let mut last = None;
    while let Some(mut part) = parts.next() {
        if let Some(start) = part.strip_prefix('>') {
            Version::parse(start.trim_start_matches('=').trim())?;
            part = parts.next().filter(|end| end.starts_with('<'))?;
        }
        let end = match part.split_once(" - ") {
            Some((start, end)) => {
                Version::parse(start.trim())?;
                end
            }
            None => part.trim_start_matches('<').trim_start_matches('='),
        };
        last = last.max(Some(Version::parse(end.trim())?));
    }
    last
}

fn names_line(a: &Affected, line: &str) -> bool {
    let versions = a.range.get("versions").and_then(Value::as_array);
    versions.into_iter().flatten().any(|entry| {
        let from = entry.get("version").and_then(Value::as_str);
        from.and_then(Version::parse)
            .is_some_and(|v| v.branch() == line)
    })
}

fn strings<'a>(a: &'a Affected, key: &str) -> Vec<&'a str> {
    let list = a.conditions.as_ref().and_then(|c| c.get(key));
    let list = list.and_then(Value::as_array).into_iter().flatten();
    list.filter_map(Value::as_str).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    Yes,
    No,
    Unknown,
}

fn ask(a: &Affected, target: &Target) -> Answer {
    if a.basis == Basis::Cpe {
        return match ask_cpe(&a.range, target.version) {
            // NVD's extra conditions are nested logic about the surroundings.
            Answer::Yes if a.conditions.is_some() => Answer::Unknown,
            answer => answer,
        };
    }
    let platforms = strings(a, "platforms");
    let known: Vec<_> = platforms
        .iter()
        .map(|p| p.to_lowercase())
        .filter(|p| p.contains("windows") || p.contains("linux"))
        .collect();
    if let Some(os) = target.os
        && !known.is_empty()
        && known.len() == platforms.len()
        && !known.iter().any(|p| p.contains(os))
    {
        return Answer::No;
    }
    ask_vendor(&a.range, target.version)
}

/// One entry of a CVE record's `versions`, or one of ours in the same form.
struct Entry {
    low: Option<Version>,
    high: High,
    affected: bool,
}

enum High {
    Below(Version),
    UpTo(Version),
    /// Everything in a line such as `8.1.*`, and below it.
    Within(Version),
    Exactly,
    Open,
}

impl Entry {
    fn read(entry: &Value) -> Option<Self> {
        let text = |key: &str| entry.get(key).and_then(Value::as_str).map(str::trim);
        let affected = match text("status")? {
            "affected" => true,
            "unaffected" => false,
            _ => return None,
        };
        // Such an entry changes status partway through its own range.
        if entry.get("changes").is_some() {
            return None;
        }
        let from = text("version")?.trim_start_matches("Apache HTTP Server ");
        let (below, up_to) = (text("lessThan"), text("lessThanOrEqual"));
        let has_end = below.is_some() || up_to.is_some();
        let high = match (below, up_to) {
            (Some("*"), _) | (_, Some("*")) => High::Open,
            (Some(end), _) => High::Below(Version::parse(end)?),
            (_, Some(end)) => match end.strip_suffix(".*") {
                Some(line) => High::Within(Version::parse(line)?),
                None => High::UpTo(Version::parse(end)?),
            },
            (None, None) => match from.strip_suffix(".*") {
                Some(line) => High::Within(Version::parse(line)?),
                None if from == "*" => High::Open,
                None => High::Exactly,
            },
        };
        let low = match from {
            "*" => None,
            "0" | "unspecified" if has_end => None,
            _ => Some(Version::parse(from.trim_end_matches(".*"))?),
        };
        Some(Self {
            low,
            high,
            affected,
        })
    }

    fn contains(&self, v: &Version) -> bool {
        self.low.as_ref().is_none_or(|low| v >= low)
            && match &self.high {
                High::Below(end) => v < end,
                High::UpTo(end) => v <= end,
                High::Within(line) => v < line || v.is_within(line),
                High::Exactly => self.low.as_ref() == Some(v),
                High::Open => true,
            }
    }

    fn is_open(&self) -> bool {
        matches!(self.high, High::Open)
    }
}

fn ask_vendor(range: &Value, v: &Version) -> Answer {
    let raw = range.get("versions").and_then(Value::as_array);
    let raw = raw.map(Vec::as_slice).unwrap_or_default();
    let entries: Vec<Entry> = raw.iter().filter_map(Entry::read).collect();
    let all_read = entries.len() == raw.len();

    // An exact range that starts in the same release line.
    let in_line = |e: &Entry| {
        let same = |low: &Version| low.branch() == v.branch() && v >= low;
        e.affected && !e.is_open() && e.low.as_ref().is_some_and(same)
    };
    let mut hits = entries.iter().filter(|e| e.contains(v)).peekable();
    if hits.peek().is_some() {
        let hits: Vec<_> = hits.collect();
        if hits.iter().any(|e| !e.affected) {
            return Answer::No;
        }
        // F5 adds "1.19.7 and everything later" beside exact ranges for the
        // lines it fixed. In those lines the exact range is the true one.
        if hits.iter().all(|e| e.is_open()) && entries.iter().any(in_line) {
            return Answer::No;
        }
        return Answer::Yes;
    }
    match range.get("defaultStatus").and_then(Value::as_str) {
        _ if !all_read => Answer::Unknown,
        Some("unaffected") => Answer::No,
        // Past the end of the range given for its line, so fixed there.
        _ if entries.iter().any(in_line) => Answer::No,
        // Often set by mistake beside exact ranges, so only trusted alone.
        Some("affected") if entries.is_empty() => Answer::Yes,
        _ => Answer::Unknown,
    }
}

fn ask_cpe(range: &Value, v: &Version) -> Answer {
    let text = |key: &str| range.get(key).and_then(Value::as_str);
    let Some(criteria) = text("criteria") else {
        return Answer::Unknown;
    };
    let mut fields = criteria.split(':').skip(5);
    let (exact, update) = (fields.next().unwrap_or("-"), fields.next().unwrap_or("*"));
    match exact {
        "-" => return Answer::Unknown,
        "*" => {}
        // A release candidate or patch level, which says little about others.
        _ if !matches!(update, "*" | "-") => return Answer::No,
        _ => {
            return match Version::parse(exact) {
                Some(exact) if exact == *v => Answer::Yes,
                Some(_) => Answer::No,
                None => Answer::Unknown,
            };
        }
    }
    let mut bounded = false;
    for (key, holds) in [
        (
            "versionStartIncluding",
            (|v, b| v >= b) as fn(&Version, &Version) -> bool,
        ),
        ("versionStartExcluding", |v, b| v > b),
        ("versionEndIncluding", |v, b| v <= b),
        ("versionEndExcluding", |v, b| v < b),
    ] {
        let Some(bound) = text(key) else { continue };
        let Some(bound) = Version::parse(bound) else {
            return Answer::Unknown;
        };
        if !holds(v, &bound) {
            return Answer::No;
        }
        bounded = true;
    }
    if bounded {
        Answer::Yes
    } else {
        Answer::Unknown
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn statement(issuer: &str, range: Value, conditions: Option<Value>) -> Affected {
        Affected {
            product: Technology::Nginx,
            basis: if range.get("criteria").is_some() {
                Basis::Cpe
            } else {
                Basis::Vendor
            },
            issuer: issuer.into(),
            range,
            conditions,
        }
    }

    fn run(version: &str, affected: &[Affected], change: impl Fn(&mut Target)) -> Verdict {
        let version = Version::parse(version).unwrap();
        let mut target = Target {
            product: Technology::Nginx,
            version: &version,
            os: None,
            unused: &[],
            ended: None,
            line_started: None,
            has_project_list: false,
        };
        change(&mut target);
        assess(affected, Some("2026-06-01"), &target)
    }

    fn verdict(version: &str, range: Value) -> Verdict {
        run(version, &[statement("cna", range, None)], |_| {})
    }

    #[test]
    fn boundaries_are_exact() {
        let range = json!({ "defaultStatus": "unaffected", "versions": [
            { "version": "8.2.*", "lessThan": "8.2.35", "status": "affected" },
            { "version": "8.3.0", "lessThanOrEqual": "8.3.4", "status": "affected" },
            { "version": "8.0.0", "lessThanOrEqual": "8.1.*", "status": "affected" },
            { "version": "7.4.2", "status": "affected" }] });
        for (version, expected) in [
            ("8.2.0", Verdict::Affected),
            ("8.2.34", Verdict::Affected),
            ("8.2.35", Verdict::Clear),
            ("8.2.35RC1", Verdict::Affected),
            ("8.3.4", Verdict::Affected),
            ("8.3.5", Verdict::Clear),
            ("8.1.99", Verdict::Affected),
            ("7.4.2", Verdict::Affected),
            ("7.4.3", Verdict::Clear),
        ] {
            assert_eq!(verdict(version, range.clone()), expected, "{version}");
        }
    }

    #[test]
    fn unreadable_or_missing_facts_are_never_clear() {
        for range in [
            json!({}),
            json!({ "versions": [{ "version": "n/a", "status": "affected" }] }),
            json!({ "defaultStatus": "unaffected", "versions": [
                { "version": "R33", "lessThan": "R36", "status": "affected" }] }),
            json!({ "defaultStatus": "affected", "versions": [
                { "version": "1.0.0", "lessThan": "1.0.5", "status": "affected" }] }),
            json!({ "criteria": "cpe:2.3:a:f5:nginx:-:*" }),
        ] {
            let got = verdict("1.30.0", range.clone());
            assert!(matches!(got, Verdict::Unclear(_)), "{range} gave {got:?}");
        }
    }

    #[test]
    fn exact_range_beats_open_one_in_the_same_line() {
        let range = json!({ "defaultStatus": "unknown", "versions": [
            { "version": "1.30.0", "lessThan": "1.30.7", "status": "affected" },
            { "version": "1.19.7", "lessThan": "*", "status": "affected" }] });
        assert_eq!(verdict("1.30.6", range.clone()), Verdict::Affected);
        assert_eq!(verdict("1.30.7", range.clone()), Verdict::Clear);
        assert_eq!(verdict("1.28.0", range), Verdict::Affected);
    }

    #[test]
    fn past_the_fix_in_its_own_line_is_clear() {
        // PHP's CVE records say "affected" by default.
        let range = json!({ "defaultStatus": "affected", "versions": [
            { "version": "8.2.5", "lessThan": "8.2.20", "status": "affected" }] });
        assert_eq!(verdict("8.2.19", range.clone()), Verdict::Affected);
        assert_eq!(verdict("8.2.20", range.clone()), Verdict::Clear);
        for unknown in ["8.2.4", "8.1.30", "8.3.0"] {
            let got = verdict(unknown, range.clone());
            assert!(matches!(got, Verdict::Unclear(_)), "{unknown} gave {got:?}");
        }
    }

    #[test]
    fn a_newer_line_than_the_flaw_has_the_fix() {
        let mut a = statement(
            "php",
            json!({ "defaultStatus": "affected", "versions": [
                { "version": "8.2.0", "lessThan": "8.2.20", "status": "affected" },
                { "version": "8.3.0", "lessThan": "8.3.8", "status": "affected" }] }),
            None,
        );
        a.product = Technology::Php;
        let line = |version: &str, started| {
            run(version, std::slice::from_ref(&a), |t| {
                t.product = Technology::Php;
                t.line_started = Some(started);
            })
        };
        // `run` dates the flaw 2026-06-01.
        assert_eq!(line("8.4.0", "2026-11-19"), Verdict::Clear);
        // Out before the flaw was known, so nothing follows.
        let early = line("8.4.0", "2025-11-19");
        assert!(matches!(early, Verdict::Unclear(_)), "{early:?}");
        let older = line("8.1.0", "2026-11-19");
        assert!(matches!(older, Verdict::Unclear(_)), "{older:?}");
    }

    #[test]
    fn a_newer_line_is_not_cleared_without_a_fix() {
        let check = |versions: Value| {
            let mut a = statement(
                "php",
                json!({ "defaultStatus": "affected", "versions": versions }),
                None,
            );
            a.product = Technology::Php;
            run("8.4.0", std::slice::from_ref(&a), |t| {
                t.product = Technology::Php;
                t.line_started = Some("2026-11-19");
            })
        };
        let fixed = json!({ "version": "8.3.0", "lessThan": "8.3.8", "status": "affected" });
        let found = json!({ "version": "(stated as: 8.3.6)", "status": "affected" });
        assert_eq!(check(json!([fixed, found])), Verdict::Clear);
        for doubt in [
            // Affected so far, which is not the same as fixed.
            json!([{ "version": "8.3.0", "lessThanOrEqual": "8.3.5", "status": "affected" }]),
            // Fixed in 8.2, but 8.3 has no fix yet.
            json!([
                { "version": "8.2.0", "lessThan": "8.2.20", "status": "affected" },
                { "version": "8.3.0", "lessThanOrEqual": "8.3.5", "status": "affected" }]),
            // Words that nobody could turn into a range.
            json!([fixed, { "version": "(stated as: >= 8.3, maybe later)", "status": "affected" }]),
        ] {
            let got = check(doubt.clone());
            assert!(!matches!(got, Verdict::Clear), "{doubt} gave {got:?}");
        }
    }

    #[test]
    fn stated_ranges_need_an_end() {
        let last = |text: &str| last_stated(&json!({ "version": format!("(stated as: {text})") }));
        for (text, end) in [
            ("8.3.6", "8.3.6"),
            ("> 8.1.11, < 8.1.28", "8.1.28"),
            ("7.3.27 - 7.3.33, 8.3.0 - 8.3.7", "8.3.7"),
        ] {
            assert_eq!(last(text), Version::parse(end), "{text}");
        }
        for text in [
            ">= 8.3",
            "> 8.1.11, 8.2.0",
            "8.3.0 -",
            "8.3 and later",
            "",
            "< 8.2.1, >= 8.3",
        ] {
            assert_eq!(last(text), None, "{text}");
        }
    }

    #[test]
    fn the_project_outranks_everyone() {
        let all = [
            statement(
                "nvd",
                json!({ "criteria": "cpe:2.3:a:f5:nginx:*:*", "versionEndExcluding": "9.0" }),
                None,
            ),
            statement(
                "nginx.org",
                json!({ "defaultStatus": "unaffected", "versions": [
                    { "version": "1.0.0", "lessThanOrEqual": "1.31.8", "status": "affected" },
                    { "version": "1.30.7", "lessThanOrEqual": "1.30.*", "status": "unaffected" }] }),
                None,
            ),
        ];
        assert_eq!(run("1.30.6", &all, |_| {}), Verdict::Affected);
        assert_eq!(run("1.30.7", &all, |_| {}), Verdict::Clear);
        assert_eq!(run("1.31.9", &all, |_| {}), Verdict::Clear);

        // Without the project's word, a complete project list raises doubt.
        let listed = run("1.30.7", &all[..1], |t| t.has_project_list = true);
        assert!(matches!(listed, Verdict::Unclear(_)));
    }

    #[test]
    fn platform_and_unused_modules_rule_flaws_out() {
        let range =
            json!({ "versions": [{ "version": "0", "lessThan": "*", "status": "affected" }] });
        let conditions = json!({ "modules": ["ngx_http_v2_module"], "platforms": ["Windows"] });
        let all = [statement("cna", range, Some(conditions))];
        assert_eq!(run("1.0", &all, |_| {}), Verdict::Affected);
        assert_eq!(
            run("1.0", &all, |t| t.os = Some("windows")),
            Verdict::Affected
        );
        assert_eq!(run("1.0", &all, |t| t.os = Some("linux")), Verdict::Clear);
        let unused = ["NGX_HTTP_V2_MODULE".to_string()];
        let version = Version::parse("1.0").unwrap();
        let target = Target {
            product: Technology::Nginx,
            version: &version,
            os: None,
            unused: &unused,
            ended: None,
            line_started: None,
            has_project_list: false,
        };
        assert_eq!(assess(&all, None, &target), Verdict::Clear);
    }

    #[test]
    fn php_lines_missing_from_the_list_follow_the_cve_record() {
        let mut project = statement(
            "php/php-src",
            json!({ "defaultStatus": "unaffected", "versions": [
                { "version": "8.2.0", "lessThan": "8.2.36", "status": "affected" }] }),
            None,
        );
        let mut issuer = statement(
            "php",
            json!({ "defaultStatus": "unaffected", "versions": [
                { "version": "0", "lessThan": "8.2.99", "status": "affected" }] }),
            None,
        );
        project.product = Technology::Php;
        issuer.product = Technology::Php;
        let all = [project, issuer];
        let php = |t: &mut Target| t.product = Technology::Php;
        assert_eq!(run("8.1.34", &all, php), Verdict::Affected);
        assert_eq!(run("8.2.36", &all, php), Verdict::Clear, "listed, so exact");
    }

    #[test]
    fn unsupported_php_is_not_cleared_by_newer_advisories() {
        let mut a = statement(
            "php/php-src",
            json!({ "defaultStatus": "unaffected", "versions": [
                { "version": "8.2.0", "lessThan": "8.2.36", "status": "affected" }] }),
            None,
        );
        a.product = Technology::Php;
        let php = |t: &mut Target| t.product = Technology::Php;
        assert_eq!(run("8.1.34", std::slice::from_ref(&a), php), Verdict::Clear);
        let ended = run("8.1.34", &[a], |t| {
            t.product = Technology::Php;
            t.ended = Some("2025-12-31");
        });
        assert!(matches!(ended, Verdict::Unclear(_)));
    }
}
