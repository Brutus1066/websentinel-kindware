//! How fresh each source is, and what counts as old news.

use std::io::Write;

use anyhow::Result;
use jiff::Timestamp;
use serde_json::json;

use crate::clock::{days, stamp};
use crate::config::Config;
use crate::storage::{AdvisoryRow, Storage};
use crate::text::clean;

/// The projects' lists go back to 2009. `check` uses all of it, but a list
/// of news should not. What CISA says is exploited is never too old.
pub fn is_old(row: &AdvisoryRow, now: Timestamp) -> bool {
    let limit = stamp(now - days(365));
    match &row.published {
        _ if row.kev_added.is_some() => false,
        Some(published) => *published < limit,
        // Without a date, the year in the id has to do.
        None => row.id.get(4..8) < limit.get(..4),
    }
}

/// One line when all is well, otherwise a line for each problem.
pub fn freshness(sources: &[SourceState], out: &mut impl Write) -> Result<()> {
    for source in sources.iter().filter(|s| s.is_bad()) {
        writeln!(out, "{}", source.line())?;
    }
    if !sources.iter().any(SourceState::is_bad) {
        let on = sources.iter().filter(|s| s.health != "off");
        if let Some(oldest) = on.min_by_key(|s| s.last_success) {
            writeln!(
                out,
                "All sources are up to date. Last sync: {}.",
                oldest.age
            )?;
        }
    }
    Ok(())
}

pub struct SourceState {
    pub name: String,
    pub health: String,
    pub last_success: Option<Timestamp>,
    pub next_retry: Option<Timestamp>,
    pub age: String,
    pub error: Option<String>,
    /// No complete sync within the time allowed.
    pub outdated: bool,
}

impl SourceState {
    pub fn is_bad(&self) -> bool {
        self.health != "ok" && self.health != "off"
    }

    pub fn line(&self) -> String {
        let mark = match self.health.as_str() {
            "ok" | "off" => "",
            _ => "WARNING ",
        };
        let error = match &self.error {
            Some(error) => format!(" ({})", clean(error, 200)),
            None => String::new(),
        };
        format!(
            "{mark}{}: {}, last complete sync {}{error}",
            self.name, self.health, self.age
        )
    }

    pub fn json(&self) -> serde_json::Value {
        json!({
            "name": self.name,
            "health": self.health,
            "last_success": self.last_success.map(stamp),
            "error": self.error,
        })
    }
}

pub fn source_states(config: &Config, store: &Storage, now: Timestamp) -> Result<Vec<SourceState>> {
    let mut states = Vec::new();
    for (name, enabled, stale_after) in config.feeds() {
        let row = store.source(name)?;
        let health = if enabled {
            row.health_at(now, stale_after)
        } else {
            "off"
        };
        states.push(SourceState {
            health: health.to_string(),
            age: row.last_success.map_or("never".into(), |at| age(now, at)),
            last_success: row.last_success,
            next_retry: row.next_retry,
            outdated: enabled
                && row
                    .last_success
                    .is_none_or(|at| now.duration_since(at).as_hours() >= i64::from(stale_after)),
            name: row.name,
            error: row.last_error,
        });
    }
    Ok(states)
}

pub fn age(now: Timestamp, then: Timestamp) -> String {
    let minutes = now.duration_since(then).as_mins().max(0);
    match minutes {
        0..=1 => "just now".into(),
        2..=119 => format!("{minutes} minutes ago"),
        120..=2879 => format!("{} hours ago", minutes / 60),
        _ => format!("{} days ago", minutes / 1440),
    }
}
