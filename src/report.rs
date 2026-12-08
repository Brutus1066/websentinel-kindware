//! Reports. Every format escapes remote text for the place it will be read.

use serde_json::{Value, json};

use crate::assess;
use crate::domain::{Affected, Basis};

const FOOTER: &str = "WebSentinel by LAZYFROG | kindware.dev";
const NVD_NOTICE: &str =
    "This product uses the NVD API but is not endorsed or certified by the NVD.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Format {
    Markdown,
    Bbcode,
    Html,
    Csv,
    Json,
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub score: Option<f64>,
    pub exploited_since: Option<String>,
    pub technologies: Vec<String>,
    pub published: Option<String>,
    /// Readable statements of affected versions, as the sources gave them.
    pub affected: Vec<String>,
    /// (url, kind)
    pub links: Vec<(String, String)>,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Report {
    pub title: String,
    pub generated_at: String,
    pub synthetic: bool,
    /// One line per source, saying how fresh it is.
    pub sources: Vec<String>,
    pub entries: Vec<Entry>,
}

/// States affected versions without inferring anything the source did not.
pub fn describe(affected: &Affected) -> Vec<String> {
    let product = affected.product.key();
    let text = |value: &Value, key: &str| value.get(key).and_then(Value::as_str).map(String::from);
    let mut found = Vec::new();
    match affected.basis {
        Basis::Vendor => {
            let versions = affected.range.get("versions").and_then(Value::as_array);
            for v in versions.into_iter().flatten() {
                if v.get("status").and_then(Value::as_str) != Some("affected") {
                    continue;
                }
                let Some(from) = text(v, "version") else {
                    continue;
                };
                // Some Apache records repeat the product name here.
                let from = from.trim_start_matches("Apache HTTP Server ");
                let mut line = match (text(v, "lessThan"), text(v, "lessThanOrEqual")) {
                    (Some(end), _) if from == "0" && end == "*" => {
                        format!("{product}, every version")
                    }
                    (Some(end), _) if from == "0" => format!("{product} before {end}"),
                    (None, Some(end)) if from == "0" => format!("{product} through {end}"),
                    (Some(end), _) if end == "*" => {
                        format!("{product} {from} onwards (no end stated)")
                    }
                    (Some(end), _) => format!("{product} {from} up to, not including, {end}"),
                    (None, Some(end)) => format!("{product} {from} through {end}"),
                    (None, None) => format!("{product} {from}"),
                };
                if v.get("changes").is_some() {
                    line.push_str(" (the source lists exceptions)");
                }
                found.push(line);
            }
            let fixed: Vec<_> = versions
                .into_iter()
                .flatten()
                .filter(|v| v["status"] == "unaffected" && assess::rank(affected) == 0)
                .filter_map(|v| text(v, "version"))
                .collect();
            if !fixed.is_empty() {
                found.push(format!("{product} fixed in {}", fixed.join(" and ")));
            }
            if found.is_empty() {
                found.push(format!("{product}: affected, versions not stated"));
            }
        }
        Basis::Cpe => {
            let range = &affected.range;
            let mut parts = Vec::new();
            for (key, words) in [
                ("versionStartIncluding", "from"),
                ("versionStartExcluding", "after"),
                ("versionEndExcluding", "before"),
                ("versionEndIncluding", "through"),
            ] {
                if let Some(version) = text(range, key) {
                    parts.push(format!("{words} {version}"));
                }
            }
            if parts.is_empty() {
                // cpe:2.3:a:vendor:product:version:...
                let exact = text(range, "criteria")
                    .and_then(|c| c.split(':').nth(5).map(String::from))
                    .filter(|v| v != "*" && v != "-");
                parts.push(exact.unwrap_or_else(|| "all versions listed by NVD".into()));
            }
            found.push(format!("{product} {} (NVD)", parts.join(" ")));
        }
    }
    if let Some(note) = condition_note(affected) {
        for line in &mut found {
            line.push_str(&note);
        }
    }
    found
}

/// Names the module or platform the source limits the flaw to.
fn condition_note(affected: &Affected) -> Option<String> {
    let conditions = affected.conditions.as_ref()?;
    // NVD's conditions are nested logic; say they exist rather than guess.
    if affected.basis == Basis::Cpe {
        return Some(" [conditions apply]".into());
    }
    let mut parts = Vec::new();
    for (key, word) in [("modules", "module"), ("platforms", "platform")] {
        let values: Vec<_> = conditions
            .get(key)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        if !values.is_empty() {
            parts.push(format!("{word}: {}", values.join(", ")));
        }
    }
    // The core package name says nothing; an extension's name does.
    if let Some(name) = conditions.get("packageName").and_then(Value::as_str)
        && name.starts_with("ext-")
    {
        parts.push(format!("extension: {name}"));
    }
    (!parts.is_empty()).then(|| format!(" ({})", parts.join("; ")))
}

/// What the issuer closest to the code says about each product. The others
/// mostly repeat it in their own words.
pub fn describe_all(affected: &[Affected]) -> Vec<String> {
    let mut lines = Vec::new();
    for a in affected {
        let same = affected.iter().filter(|other| other.product == a.product);
        if same.map(assess::rank).min() != Some(assess::rank(a)) {
            continue;
        }
        for line in describe(a) {
            if !lines.contains(&line) {
                lines.push(line);
            }
        }
    }
    lines
}

pub fn render(report: &Report, format: Format) -> String {
    match format {
        Format::Markdown => markdown(report),
        Format::Bbcode => bbcode(report),
        Format::Html => html(report),
        Format::Csv => csv(report),
        Format::Json => json_text(report),
    }
}

fn score(entry: &Entry) -> String {
    entry.score.map_or("unscored".into(), |s| format!("{s:.1}"))
}

fn date(text: Option<&str>) -> &str {
    text.and_then(|t| t.get(..10)).unwrap_or("unknown")
}

fn facts(entry: &Entry) -> String {
    let exploited = match &entry.exploited_since {
        Some(since) => format!("EXPLOITED (CISA, {})", date(Some(since))),
        None => "no confirmed exploitation".into(),
    };
    format!(
        "{} {} | {} | {} | published {}",
        entry.severity,
        score(entry),
        exploited,
        entry.technologies.join(", "),
        date(entry.published.as_deref())
    )
}

fn summary_line(report: &Report) -> String {
    let exploited = report
        .entries
        .iter()
        .filter(|e| e.exploited_since.is_some())
        .count();
    if report.entries.is_empty() {
        "Nothing stored matches. That does not prove you are safe.".into()
    } else {
        format!(
            "{} advisories, {exploited} with confirmed exploitation.",
            report.entries.len()
        )
    }
}

const DEMO_NOTICE: &str = "DEMO: every advisory in this report is made up.";

/// Stops text being read as Markdown or HTML, and `@name` from notifying.
fn escape_markdown(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '@' => out.push_str("&#64;"),
            '\\' | '`' | '*' | '_' | '[' | ']' | '#' | '|' | '~' | '!' => {
                out.push('\\');
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

fn markdown(report: &Report) -> String {
    let e = escape_markdown;
    let mut out = format!("# {}\n\n", e(&report.title));
    if report.synthetic {
        out.push_str(&format!("**{DEMO_NOTICE}**\n\n"));
    }
    out.push_str(&format!(
        "Generated {}. {}\n\n",
        report.generated_at,
        summary_line(report)
    ));
    for entry in &report.entries {
        out.push_str(&format!("## {}: {}\n\n", e(&entry.id), e(&entry.title)));
        out.push_str(&format!("{}\n\n", e(&facts(entry))));
        if !entry.affected.is_empty() {
            out.push_str("Affected:\n\n");
            for line in &entry.affected {
                out.push_str(&format!("- {}\n", e(line)));
            }
            out.push('\n');
        }
        for (url, kind) in &entry.links {
            // Angle brackets keep the URL from being read as Markdown.
            out.push_str(&format!("- {}: <{url}>\n", e(kind)));
        }
        if !entry.links.is_empty() {
            out.push('\n');
        }
    }
    out.push_str("## Sources\n\n");
    for source in &report.sources {
        out.push_str(&format!("- {}\n", e(source)));
    }
    out.push_str(&format!("\n{NVD_NOTICE}\n\n{FOOTER}\n"));
    out
}

/// Forums differ on entities, so brackets are swapped for parentheses.
fn escape_bbcode(text: &str) -> String {
    text.replace('[', "(").replace(']', ")")
}

fn bbcode(report: &Report) -> String {
    let e = escape_bbcode;
    let mut out = format!("[b]{}[/b]\n", e(&report.title));
    if report.synthetic {
        out.push_str(&format!("[b]{DEMO_NOTICE}[/b]\n"));
    }
    out.push_str(&format!(
        "Generated {}. {}\n\n",
        report.generated_at,
        summary_line(report)
    ));
    for entry in &report.entries {
        out.push_str(&format!("[b]{}[/b]: {}\n", e(&entry.id), e(&entry.title)));
        out.push_str(&format!("{}\n", e(&facts(entry))));
        if !entry.affected.is_empty() {
            out.push_str("[list]\n");
            for line in &entry.affected {
                out.push_str(&format!("[*]{}\n", e(line)));
            }
            out.push_str("[/list]\n");
        }
        for (url, kind) in &entry.links {
            out.push_str(&format!("{}: [url]{url}[/url]\n", e(kind)));
        }
        out.push('\n');
    }
    for source in &report.sources {
        out.push_str(&format!("{}\n", e(source)));
    }
    out.push_str(&format!("{NVD_NOTICE}\n{FOOTER}\n"));
    out
}

fn escape_html(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

const STYLE: &str = "body{font:16px/1.5 system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem;background:#0a0e11;color:#d7dee2}\
h1,h2{color:#a8f070}h2{font-size:1.1rem;margin-top:2rem}a{color:#5fd0c5}.f{font-family:ui-monospace,monospace}\
.x{color:#ff7b72;font-weight:700}.demo{color:#e8b563;font-weight:700}";

/// A single static file: no scripts and nothing loaded from elsewhere.
fn html(report: &Report) -> String {
    let e = escape_html;
    let title = e(&report.title);
    let mut out = format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>{title}</title>\n<style>{STYLE}</style>\n</head>\n<body>\n<h1>{title}</h1>\n"
    );
    if report.synthetic {
        out.push_str(&format!("<p class=\"demo\">{DEMO_NOTICE}</p>\n"));
    }
    out.push_str(&format!(
        "<p>Generated {}. {}</p>\n",
        e(&report.generated_at),
        summary_line(report)
    ));
    for entry in &report.entries {
        out.push_str(&format!("<h2>{}: {}</h2>\n", e(&entry.id), e(&entry.title)));
        let class = if entry.exploited_since.is_some() {
            "f x"
        } else {
            "f"
        };
        out.push_str(&format!("<p class=\"{class}\">{}</p>\n", e(&facts(entry))));
        if !entry.affected.is_empty() {
            out.push_str("<ul>\n");
            for line in &entry.affected {
                out.push_str(&format!("<li>{}</li>\n", e(line)));
            }
            out.push_str("</ul>\n");
        }
        for (url, kind) in &entry.links {
            let url = e(url);
            out.push_str(&format!(
                "<div>{}: <a href=\"{url}\" rel=\"noopener noreferrer\">{url}</a></div>\n",
                e(kind)
            ));
        }
    }
    out.push_str("<hr>\n");
    for source in &report.sources {
        out.push_str(&format!("<div>{}</div>\n", e(source)));
    }
    out.push_str(&format!(
        "<p>{NVD_NOTICE}</p>\n<p>{FOOTER}</p>\n</body>\n</html>\n"
    ));
    out
}

/// Quoted, and never starting with something a spreadsheet would run.
fn escape_csv(text: &str) -> String {
    let risky = text.starts_with(['=', '+', '-', '@', '\t', '\r']);
    let guard = if risky { "'" } else { "" };
    format!("\"{guard}{}\"", text.replace('"', "\"\""))
}

fn csv(report: &Report) -> String {
    let mut out = String::from(
        "id,severity,score,exploited_since,technologies,published,title,affected,links,synthetic\r\n",
    );
    for entry in &report.entries {
        let links: Vec<_> = entry.links.iter().map(|(url, _)| url.as_str()).collect();
        let cells = [
            entry.id.clone(),
            entry.severity.clone(),
            entry.score.map_or(String::new(), |s| format!("{s:.1}")),
            entry.exploited_since.clone().unwrap_or_default(),
            entry.technologies.join(" "),
            entry.published.clone().unwrap_or_default(),
            entry.title.clone(),
            entry.affected.join("; "),
            links.join(" "),
            report.synthetic.to_string(),
        ];
        out.push_str(&cells.map(|c| escape_csv(&c)).join(","));
        out.push_str("\r\n");
    }
    out
}

fn json_text(report: &Report) -> String {
    let advisories: Vec<_> = report
        .entries
        .iter()
        .map(|e| {
            json!({
                "id": e.id,
                "title": e.title,
                "severity": e.severity,
                "score": e.score,
                "known_exploited_since": e.exploited_since,
                "technologies": e.technologies,
                "published": e.published,
                "affected": e.affected,
                "links": e.links.iter()
                    .map(|(url, kind)| json!({ "url": url, "kind": kind }))
                    .collect::<Vec<_>>(),
                "reasons": e.reasons,
            })
        })
        .collect();
    let document = json!({
        "schema_version": 1,
        "title": report.title,
        "generated_at": report.generated_at,
        "synthetic": report.synthetic,
        "sources": report.sources,
        "advisories": advisories,
        "notice": NVD_NOTICE,
    });
    format!("{document:#}\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::Technology;

    fn hostile() -> Report {
        Report {
            title: "Test".into(),
            generated_at: "now".into(),
            synthetic: false,
            sources: vec!["nvd: ok".into()],
            entries: vec![Entry {
                id: "CVE-1900-0001".into(),
                title: "=HYPERLINK(\"x\") <script>alert(1)</script> [url]y[/url] @octocat".into(),
                severity: "HIGH".into(),
                score: None,
                exploited_since: None,
                technologies: vec!["php".into()],
                published: None,
                affected: vec!["php 1.0".into()],
                links: vec![("https://www.php.net/x".into(), "vendor".into())],
                reasons: vec![],
            }],
        }
    }

    #[test]
    fn hostile_text_stays_text_in_every_format() {
        let report = hostile();
        let html = render(&report, Format::Html);
        assert!(!html.contains("<script>"), "{html}");
        assert!(html.contains("&lt;script&gt;"));

        let bbcode = render(&report, Format::Bbcode);
        assert!(!bbcode.contains("[url]y"), "{bbcode}");

        let markdown = render(&report, Format::Markdown);
        assert!(!markdown.contains("<script>"), "{markdown}");
        assert!(!markdown.contains("@octocat"));

        let csv = render(&report, Format::Csv);
        assert!(csv.contains("\"'=HYPERLINK(\"\"x\"\")"), "{csv}");

        let json: Value = serde_json::from_str(&render(&report, Format::Json)).unwrap();
        assert_eq!(json["advisories"][0]["score"], Value::Null);
    }

    #[test]
    fn empty_report_never_claims_safety() {
        let mut report = hostile();
        report.entries.clear();
        for format in [Format::Markdown, Format::Bbcode, Format::Html] {
            assert!(render(&report, format).contains("does not prove you are safe"));
        }
    }

    #[test]
    fn versions_are_stated_not_inferred() {
        let affected = Affected {
            product: Technology::Php,
            basis: Basis::Vendor,
            issuer: "v".into(),
            range: json!({ "versions": [
                { "version": "8.2.0", "lessThan": "8.2.9", "status": "affected" },
                { "version": "8.3.0", "lessThanOrEqual": "8.3.4", "status": "affected" },
                { "version": "9.0", "lessThan": "*", "status": "affected" },
                { "version": "7.0", "status": "unaffected" }] }),
            conditions: Some(
                json!({ "modules": ["CGI"], "platforms": ["Windows"], "packageName": "php-src" }),
            ),
        };
        assert_eq!(
            describe(&affected),
            [
                "php 8.2.0 up to, not including, 8.2.9 (module: CGI; platform: Windows)",
                "php 8.3.0 through 8.3.4 (module: CGI; platform: Windows)",
                "php 9.0 onwards (no end stated) (module: CGI; platform: Windows)",
            ]
        );
    }
}
