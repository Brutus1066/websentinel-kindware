//! `websentinel watch`: works out what is new since the last round, and says
//! it once on each channel. A message that cannot be delivered is tried
//! again next round.

use std::collections::BTreeMap;
use std::io::Write;
use std::time::Duration;

use anyhow::Result;
use jiff::SignedDuration;
use serde_json::json;

use crate::check::{Checked, Checker, Subject};
use crate::clock::Clock;
use crate::config::{Config, WebhookFormat};
use crate::http::Transport;
use crate::status::source_states;
use crate::storage::Storage;
use crate::text::clean;

/// Ids named in one line before the rest are only counted.
const NAMED: usize = 3;
/// Bytes in one chat message. Discord's limit is the lowest, at 2000.
const MESSAGE: usize = 1900;

pub enum Channel {
    Screen,
    Desktop,
    Webhook {
        /// Secret: never printed or logged.
        url: Option<String>,
        format: WebhookFormat,
        site_names: bool,
    },
}

impl Channel {
    fn name(&self) -> &'static str {
        match self {
            Self::Screen => "screen",
            Self::Desktop => "desktop",
            Self::Webhook { .. } => "webhook",
        }
    }
}

/// The screen, plus whatever the configuration asks for.
pub fn channels(config: &Config) -> Vec<Channel> {
    let notify = &config.notify;
    let mut found = vec![Channel::Screen];
    if notify.desktop {
        found.push(Channel::Desktop);
    }
    if !notify.webhook_env.is_empty() {
        let url = std::env::var(&notify.webhook_env).ok();
        found.push(Channel::Webhook {
            url: url.map(|u| u.trim().to_string()).filter(|u| !u.is_empty()),
            format: notify.format,
            site_names: notify.send_site_names,
        });
    }
    found
}

/// One thing worth saying once.
struct News {
    key: String,
    /// Which site, counted from 1. `None` for news about WebSentinel itself.
    site: Option<usize>,
    /// What it is about, such as `php 8.4.1`.
    subject: String,
    kind: Kind,
}

#[derive(PartialEq)]
enum Kind {
    Flaw {
        cve: String,
        update: Option<String>,
    },
    Exploited {
        cve: String,
        update: Option<String>,
    },
    Unsupported(String),
    /// The site could not be checked, so silence would prove nothing.
    Unchecked,
    Problem,
    /// An advisory of a watched GitHub project.
    Project {
        severity: String,
        url: String,
    },
}

/// A subject to watch, or the name of one and why it cannot be checked.
pub type Target = (String, Result<Subject, String>);

/// Checks every site and tells each channel what it has not heard yet.
/// Returns whether every site was checked and every message got through.
pub fn round(
    config: &Config,
    targets: &[Target],
    store: &mut Storage,
    transport: &dyn Transport,
    clock: &dyn Clock,
    channels: &[Channel],
    out: &mut impl Write,
) -> Result<bool> {
    let news = collect(config, targets, store, transport, clock, out)?;
    let mut complete = !news.iter().any(|n| n.kind == Kind::Unchecked);
    for channel in channels {
        let mut fresh = Vec::new();
        for item in &news {
            if !store.was_sent(&item.key, channel.name())? {
                fresh.push(item);
            }
        }
        if fresh.is_empty() {
            if matches!(channel, Channel::Screen) {
                writeln!(out, "Nothing new.")?;
            }
            continue;
        }
        let result = match channel {
            Channel::Screen => {
                writeln!(out, "{}", lines(targets, &fresh, true).join("\n"))?;
                Ok(())
            }
            Channel::Desktop => desktop(&lines(targets, &fresh, true)),
            Channel::Webhook {
                url,
                format,
                site_names,
            } => webhook(
                url.as_deref(),
                *format,
                &lines(targets, &fresh, *site_names),
            ),
        };
        match result {
            Ok(()) => {
                let keys: Vec<_> = fresh.iter().map(|n| n.key.as_str()).collect();
                store.mark_sent(&keys, channel.name(), clock.now())?;
            }
            Err(why) => {
                complete = false;
                writeln!(
                    out,
                    "WARNING {}: not delivered, will try again ({why})",
                    channel.name()
                )?;
            }
        }
    }
    Ok(complete)
}

fn collect(
    config: &Config,
    targets: &[Target],
    store: &Storage,
    transport: &dyn Transport,
    clock: &dyn Clock,
    out: &mut impl Write,
) -> Result<Vec<News>> {
    let mut news = Vec::new();
    // Silence must not look like safety, so old data is news too.
    for source in source_states(config, store, clock.now())? {
        if source.outdated {
            let since = source.last_success.map_or("never worked".into(), |at| {
                format!("last worked {}", &at.to_string()[..10])
            });
            news.push(News {
                key: format!("source|{}|{:?}", source.name, source.last_success),
                site: None,
                subject: format!("{} is out of date, {since}", source.name),
                kind: Kind::Problem,
            });
        }
    }
    // Only recent ones, so that adding a project does not bring years of news.
    let days = SignedDuration::from_hours(24 * i64::from(config.watch.initial_backfill_days));
    let since = (clock.now() - days).to_string();
    for notice in store.notices(&config.watch.repositories)? {
        if notice.published.as_str() >= &since[..10] {
            news.push(News {
                key: format!("github|{}|{}", notice.repository, notice.id),
                site: None,
                subject: notice.repository.clone(),
                kind: Kind::Project {
                    url: notice.url(),
                    severity: notice.severity,
                },
            });
        }
    }
    let checker = Checker::new(config, store, transport, clock)?;
    for (index, (site, subject)) in targets.iter().enumerate() {
        let results = match subject {
            Ok(subject) => checker.subject(subject).map_err(|e| format!("{e:#}")),
            Err(error) => Err(error.clone()),
        };
        match results {
            Ok(results) => {
                for why in subject.iter().flat_map(|s| &s.unreadable) {
                    // Without the reason, which can name your folders.
                    let product = why.split(' ').next().unwrap_or("program");
                    news.push(News {
                        key: format!("unreadable|{why}"),
                        site: None,
                        subject: format!("one {product} on this computer could not be checked"),
                        kind: Kind::Problem,
                    });
                }
                for checked in &results {
                    site_news(site, index + 1, checked, &mut news);
                }
            }
            Err(error) => {
                let name = clean(site, 80);
                let error = clean(&error, 300);
                writeln!(out, "WARNING cannot check {name}: {error}")?;
                // Said again each day for as long as it lasts.
                let today = &clock.now().to_string()[..10];
                news.push(News {
                    key: format!("unchecked|{site}|{today}"),
                    site: Some(index + 1),
                    subject: String::new(),
                    kind: Kind::Unchecked,
                });
            }
        }
    }
    Ok(news)
}

fn site_news(site: &str, number: usize, checked: &Checked, news: &mut Vec<News>) {
    let subject = format!("{} {}", checked.product, checked.version);
    let base = format!("{site}|{subject}");
    let mut add = |key: String, kind: Kind| {
        news.push(News {
            key,
            site: Some(number),
            subject: subject.clone(),
            kind,
        });
    };
    let update = checked.notes.iter().find(|n| n.starts_with("UPDATE"));
    if !checked.supported {
        let note = checked.notes.iter().find(|n| !n.starts_with("UPDATE"));
        let note = note.cloned().unwrap_or_default();
        add(format!("eol|{base}"), Kind::Unsupported(note));
    }
    for finding in checked.affected.iter().filter(|f| f.included) {
        let (cve, update) = (finding.id.clone(), update.cloned());
        add(
            format!("flaw|{base}|{cve}"),
            Kind::Flaw {
                cve: cve.clone(),
                update: update.clone(),
            },
        );
        if finding.known_exploited_since.is_some() {
            add(
                format!("exploited|{base}|{cve}"),
                Kind::Exploited { cve, update },
            );
        }
    }
}

/// One line per subject, what is being exploited first. Built only from ids,
/// versions and your own site names, so a source's prose never reaches a chat
/// window.
fn lines(targets: &[Target], news: &[&News], site_names: bool) -> Vec<String> {
    #[derive(Default)]
    struct Group<'a> {
        flaws: Vec<&'a str>,
        exploited: Vec<&'a str>,
        unsupported: Option<&'a str>,
        update: Option<&'a str>,
        unchecked: bool,
    }
    let mut groups: BTreeMap<(usize, &str), Group> = BTreeMap::new();
    let mut urgent = Vec::new();
    let mut lines = Vec::new();
    // Per GitHub project: the (severity, address) of each new advisory.
    let mut projects: BTreeMap<&str, Vec<(&str, &str)>> = BTreeMap::new();
    for item in news {
        let Some(site) = item.site else {
            match &item.kind {
                Kind::Project { severity, url } => {
                    let list = projects.entry(&item.subject).or_default();
                    list.push((severity, url));
                }
                _ => lines.push(format!("Warning: {}", item.subject)),
            }
            continue;
        };
        let group = groups.entry((site, &item.subject)).or_default();
        match &item.kind {
            Kind::Flaw { cve, update } => {
                group.flaws.push(cve);
                group.update = update.as_deref();
            }
            Kind::Exploited { cve, update } => {
                group.exploited.push(cve);
                group.update = update.as_deref();
            }
            Kind::Unsupported(note) => group.unsupported = Some(note),
            Kind::Unchecked => group.unchecked = true,
            Kind::Problem | Kind::Project { .. } => {}
        }
    }
    let named = |ids: &[&str]| {
        let mut text = ids[..ids.len().min(NAMED)].join(", ");
        if ids.len() > NAMED {
            text += &format!(" and {} more", ids.len() - NAMED);
        }
        text
    };
    for ((site, subject), group) in groups {
        let name = match targets.get(site - 1) {
            Some((name, _)) if site_names => clean(name, 60),
            _ => format!("site {site}"),
        };
        if group.unchecked {
            lines.push(format!("Warning: {name} could not be checked"));
            continue;
        }
        let is_urgent = !group.exploited.is_empty();
        let mut parts = Vec::new();
        if !group.exploited.is_empty() {
            parts.push(format!("BEING EXPLOITED: {}", named(&group.exploited)));
        }
        let others: Vec<_> = group
            .flaws
            .into_iter()
            .filter(|f| !group.exploited.contains(f))
            .collect();
        if !others.is_empty() {
            let word = if others.len() == 1 { "flaw" } else { "flaws" };
            parts.push(format!("{} new {word}: {}", others.len(), named(&others)));
        }
        parts.extend(group.unsupported.map(String::from));
        parts.extend(group.update.map(String::from));
        let line = format!("{name}, {subject}. {}", parts.join(". "));
        if is_urgent {
            urgent.push(line);
        } else {
            lines.push(line);
        }
    }
    lines.extend(projects.into_iter().map(project_line));
    urgent.extend(lines);
    urgent
}

/// One line per project, however many it published.
fn project_line((repository, list): (&str, Vec<(&str, &str)>)) -> String {
    if let [(severity, url)] = list[..] {
        return format!("{repository}: new {severity} advisory. {url}");
    }
    let counts: Vec<_> = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNSCORED"]
        .iter()
        .filter_map(|wanted| {
            let count = list.iter().filter(|(s, _)| s == wanted).count();
            (count > 0).then(|| format!("{count} {}", wanted.to_lowercase()))
        })
        .collect();
    format!(
        "{repository}: {} new advisories ({}). https://github.com/{repository}/security/advisories",
        list.len(),
        counts.join(", ")
    )
}

/// Only a few lines fit in a notification, so the rest are counted.
fn desktop(lines: &[String]) -> Result<(), String> {
    let mut text = lines[..lines.len().min(NAMED)].join("\n");
    if lines.len() > NAMED {
        text += &format!("\n+ {} more in the dashboard", lines.len() - NAMED);
    }
    // Linux shows a little HTML in notifications.
    if cfg!(not(windows)) {
        text = text.replace('&', "&amp;").replace('<', "&lt;");
    }
    notify_rust::Notification::new()
        .summary("WebSentinel")
        .body(&text)
        .show()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Splits at line ends into messages of at most `max` bytes, so that nothing
/// is cut off and then taken for delivered.
fn split(lines: &[String], max: usize) -> Vec<String> {
    let mut messages: Vec<String> = Vec::new();
    for line in lines {
        match messages.last_mut() {
            Some(last) if last.len() + 1 + line.len() <= max => {
                last.push('\n');
                last.push_str(line);
            }
            _ => messages.push(line.clone()),
        }
    }
    messages
}

/// HTTPS only, except to this computer. No redirects, and errors never
/// contain the address.
fn webhook(url: Option<&str>, format: WebhookFormat, lines: &[String]) -> Result<(), String> {
    let url = url.ok_or("the environment variable with the address is empty")?;
    if !is_safe_address(url) {
        return Err("the address must start with https://".into());
    }
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(20)))
        .user_agent(concat!("websentinel/", env!("CARGO_PKG_VERSION")))
        .build()
        .into();
    for (index, text) in split(lines, MESSAGE).iter().enumerate() {
        if index > 0 {
            // Chat services refuse messages that come too fast.
            std::thread::sleep(Duration::from_secs(1));
        }
        let (body, kind) = payload(format, text);
        let response = agent
            .post(url)
            .header("Content-Type", kind)
            .send(body)
            .map_err(|_| "cannot connect".to_string())?;
        match response.status().as_u16() {
            200..=299 => {}
            status => return Err(format!("HTTP {status}")),
        }
    }
    Ok(())
}

fn is_safe_address(url: &str) -> bool {
    if url.starts_with("https://") {
        return true;
    }
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    // `user@evil.example` would hide the real host behind a harmless name.
    if host.contains('@') {
        return false;
    }
    let host = host.split(':').next().unwrap_or("");
    host == "127.0.0.1" || host == "localhost"
}

fn payload(format: WebhookFormat, text: &str) -> (String, &'static str) {
    let text = format!("WebSentinel\n{text}");
    match format {
        WebhookFormat::Discord => (
            // Whatever the text says, it must not ping anyone.
            json!({ "content": text, "allowed_mentions": { "parse": [] } }).to_string(),
            "application/json",
        ),
        WebhookFormat::Slack => {
            let text = text
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            (json!({ "text": text }).to_string(), "application/json")
        }
        WebhookFormat::Text => (text, "text/plain; charset=utf-8"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhooks_stay_encrypted_unless_local() {
        for good in [
            "https://discord.com/api/webhooks/1/x",
            "http://127.0.0.1:8080/x",
            "http://localhost/x",
        ] {
            assert!(is_safe_address(good), "{good}");
        }
        for bad in [
            "http://example.com/",
            "http://127.0.0.1.example.com/",
            "http://localhost:80@example.com/",
            "ftp://localhost/",
            "discord.com/x",
        ] {
            assert!(!is_safe_address(bad), "{bad}");
        }
    }

    #[test]
    fn chat_messages_cannot_ping_or_link() {
        let (body, _) = payload(WebhookFormat::Discord, "@everyone");
        assert!(body.contains(r#""parse":[]"#), "{body}");
        let (body, _) = payload(WebhookFormat::Slack, "<!channel>");
        assert!(!body.contains("<!"), "{body}");
    }

    #[test]
    fn long_news_is_split_and_never_cut() {
        let lines: Vec<_> = (0..200).map(|n| format!("site {n}, é: a flaw")).collect();
        let messages = split(&lines, MESSAGE);
        assert!(messages.len() > 1);
        assert!(messages.iter().all(|m| m.len() <= MESSAGE));
        assert_eq!(messages.join("\n"), lines.join("\n"));
    }
}
