//! Runs a sync: fetch, normalise, store, and remember how far we got.

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::Result;
use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};

use crate::clock::Clock;
use crate::config::Config;
use crate::domain::Technology;
use crate::http::{FetchError, Fetcher, Transport};
use crate::products::{self, Query};
use crate::sources::{kev, nvd};
use crate::storage::{Counts, Storage};
use crate::text::clean;

/// Windows overlap, in case NVD publishes a change late.
const OVERLAP: TimeDelta = TimeDelta::hours(2);
const REFRESH_AFTER: TimeDelta = TimeDelta::days(7);
const REFRESH_LIMIT: u32 = 10;
const MAX_RESTARTS: u32 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Complete,
    /// Everything received was kept, but something is missing.
    Incomplete(String),
}

#[derive(Debug, Clone)]
pub struct SourceReport {
    pub name: &'static str,
    pub outcome: Outcome,
    pub counts: Counts,
}

/// Why a source stopped early.
enum Stop {
    Fetch(FetchError),
    /// Our own failure, such as a full disk. Ends the whole sync.
    Local(anyhow::Error),
}

impl From<FetchError> for Stop {
    fn from(error: FetchError) -> Self {
        Self::Fetch(error)
    }
}

impl From<anyhow::Error> for Stop {
    fn from(error: anyhow::Error) -> Self {
        Self::Local(error)
    }
}

pub struct Sync<'a> {
    pub config: &'a Config,
    pub transport: &'a dyn Transport,
    pub clock: &'a dyn Clock,
    pub nvd_key: Option<&'a str>,
    pub progress: &'a dyn Fn(&str),
}

impl Sync<'_> {
    /// CISA goes first, so NVD can fill in the exploited advisories it finds.
    pub fn run(&self, store: &mut Storage) -> Result<Vec<SourceReport>> {
        let mut reports = Vec::new();
        if self.config.sources.kev.enabled {
            reports.push(self.source(store, "kev")?);
        }
        if self.config.sources.nvd.enabled {
            reports.push(self.source(store, "nvd")?);
        }
        Ok(reports)
    }

    fn source(&self, store: &mut Storage, name: &'static str) -> Result<SourceReport> {
        let mut counts = Counts::default();
        let now = self.clock.now();
        if let Some(at) = store.source(name)?.next_retry
            && at > now
        {
            let minutes = (at - now).num_minutes() + 1;
            let why = format!("skipped, the source asked us to wait {minutes} more min");
            return Ok(SourceReport {
                name,
                outcome: Outcome::Incomplete(why),
                counts,
            });
        }

        let result = match name {
            "kev" => self.kev(store, &mut counts),
            _ => self.nvd(store, &mut counts),
        };
        let now = self.clock.now();
        let outcome = match result {
            Ok(()) => {
                store.source_succeeded(name, now)?;
                Outcome::Complete
            }
            Err(Stop::Fetch(error)) => {
                let next_retry = match &error {
                    FetchError::RateLimited { retry_after } => {
                        let wait = retry_after.unwrap_or(Duration::from_secs(300));
                        Some(now + wait.min(Duration::from_secs(3600)))
                    }
                    _ => None,
                };
                let message = clean(&error.to_string(), 300);
                store.source_failed(name, now, error.category(), &message, next_retry)?;
                Outcome::Incomplete(message)
            }
            Err(Stop::Local(error)) => return Err(error),
        };
        Ok(SourceReport {
            name,
            outcome,
            counts,
        })
    }

    fn kev(&self, store: &mut Storage, counts: &mut Counts) -> Result<(), Stop> {
        (self.progress)("CISA known exploited vulnerabilities");
        let watched = self.config.watch.technologies();
        let cursor: KevCursor = store.cursor("kev")?;
        // An unchanged catalogue must still be read if the watch list changed.
        let etag = cursor.etag.filter(|_| cursor.watched == watched);
        let headers: Vec<_> = etag.iter().map(|e| ("If-None-Match", e.as_str())).collect();
        let fetcher = Fetcher::new(self.transport, self.clock, Duration::from_secs(1));
        let response = fetcher.get(kev::URL, &headers)?;
        if response.status == 304 && etag.is_some() {
            return Ok(());
        }
        let entries = kev::parse(&response.body).map_err(FetchError::Malformed)?;
        let cursor = KevCursor {
            etag: response.etag,
            watched,
        };
        counts.add(store.replace_kev(&entries, &cursor.watched, &cursor, self.clock.now())?);
        Ok(())
    }

    fn nvd(&self, store: &mut Storage, counts: &mut Counts) -> Result<(), Stop> {
        // NVD's published limits: 5 requests per 30 s, or 50 with a key.
        let gap = match self.nvd_key {
            Some(_) => Duration::from_millis(700),
            None => Duration::from_millis(6500),
        };
        let client = NvdClient {
            fetcher: Fetcher::new(self.transport, self.clock, gap),
            key: self.nvd_key,
        };
        let watched = self.config.watch.technologies();
        let target = self.clock.now();
        let mut cursor: NvdCursor = store.cursor("nvd")?;
        let mut malformed = 0;
        for technology in &watched {
            (self.progress)(&format!("NVD: {}", technology.key()));
            for query in products::queries(*technology) {
                let run = QueryRun {
                    sync: self,
                    client: &client,
                    watched: &watched,
                    query: *query,
                    target,
                };
                malformed += run.catch_up(store, &mut cursor, counts)?;
            }
        }

        let queue = store.refresh_queue(target - REFRESH_AFTER, REFRESH_LIMIT)?;
        if !queue.is_empty() {
            (self.progress)(&format!("NVD: {} individual lookups", queue.len()));
        }
        for cve in queue {
            let mut page = client.page(&nvd::cve_url(&cve))?;
            malformed += page.malformed;
            page.candidates.retain(|c| c.cve == cve);
            let now = self.clock.now();
            counts.add(store.save_nvd::<NvdCursor>(&page.candidates, &watched, None, now)?);
            if page.candidates.is_empty() {
                store.mark_checked(&cve, now)?;
            }
        }

        if malformed > 0 {
            let message = format!("{malformed} records could not be read and will be retried");
            return Err(FetchError::Malformed(message).into());
        }
        Ok(())
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct KevCursor {
    etag: Option<String>,
    watched: Vec<Technology>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct NvdCursor {
    queries: BTreeMap<String, Position>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Position {
    /// Everything modified up to here has been stored.
    through: Option<DateTime<Utc>>,
    /// A window that was started but not finished.
    pending: Option<Window>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Window {
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    next: u32,
    total: Option<u32>,
    malformed: u32,
}

struct NvdClient<'a> {
    fetcher: Fetcher<'a>,
    key: Option<&'a str>,
}

impl NvdClient<'_> {
    fn page(&self, url: &str) -> Result<nvd::Page, FetchError> {
        let headers: Vec<_> = self.key.iter().map(|key| ("apiKey", *key)).collect();
        let response = self
            .fetcher
            .get(url, &headers)
            .map_err(|error| match error {
                // NVD answers 404 to a key it does not accept.
                FetchError::Malformed(m) if m == "HTTP 404" && self.key.is_some() => {
                    FetchError::Unauthorized("check your NVD API key".into())
                }
                other => other,
            })?;
        nvd::parse(&response.body).map_err(FetchError::Malformed)
    }
}

struct QueryRun<'a> {
    sync: &'a Sync<'a>,
    client: &'a NvdClient<'a>,
    watched: &'a [Technology],
    query: Query,
    target: DateTime<Utc>,
}

impl QueryRun<'_> {
    /// Works through windows until `target`. Returns the number of unreadable
    /// records; the position does not move past a window that had any.
    fn catch_up(
        &self,
        store: &mut Storage,
        cursor: &mut NvdCursor,
        counts: &mut Counts,
    ) -> Result<u32, Stop> {
        let key = self.query.key();
        loop {
            let position = cursor.queries.entry(key.clone()).or_default().clone();
            let window = position
                .pending
                .unwrap_or_else(|| self.next_window(position.through));
            let window = self.finish(window, position.through, &key, store, cursor, counts)?;
            if window.malformed > 0 || window.end >= self.target {
                return Ok(window.malformed);
            }
        }
    }

    /// Reads the rest of one window, saving the position after every page.
    fn finish(
        &self,
        mut window: Window,
        through: Option<DateTime<Utc>>,
        key: &str,
        store: &mut Storage,
        cursor: &mut NvdCursor,
        counts: &mut Counts,
    ) -> Result<Window, Stop> {
        let mut restarts = 0;
        loop {
            let url = nvd::window_url(self.query, window.start, window.end, window.next);
            let page = self.client.page(&url)?;
            if page.start != window.next {
                return Err(FetchError::Malformed("wrong page returned".into()).into());
            }
            // Records modified since then leave the window and shift the
            // rest, which could skip some. Read the window again.
            if window.total.is_some_and(|total| total != page.total) {
                restarts += 1;
                if restarts > MAX_RESTARTS {
                    return Err(FetchError::Unavailable("results keep changing".into()).into());
                }
                window.next = 0;
                window.total = None;
                window.malformed = 0;
                continue;
            }
            if page.count == 0 && window.next < page.total {
                return Err(FetchError::Malformed("empty page returned".into()).into());
            }
            window.total = Some(page.total);
            window.next += page.count;
            window.malformed += page.malformed;

            let done = window.next >= page.total;
            let position = Position {
                through: if done && window.malformed == 0 {
                    Some(window.end)
                } else {
                    through
                },
                pending: (!done).then(|| window.clone()),
            };
            cursor.queries.insert(key.to_string(), position);
            let now = self.sync.clock.now();
            counts.add(store.save_nvd(&page.candidates, self.watched, Some(&*cursor), now)?);
            if done {
                return Ok(window);
            }
        }
    }

    fn next_window(&self, through: Option<DateTime<Utc>>) -> Window {
        let backfill = TimeDelta::days(self.sync.config.watch.initial_backfill_days.into());
        let start = match through {
            Some(through) => through.min(self.target) - OVERLAP,
            None => self.target - backfill,
        };
        Window {
            start,
            end: self
                .target
                .min(start + TimeDelta::days(nvd::MAX_WINDOW_DAYS)),
            next: 0,
            total: None,
            malformed: 0,
        }
    }
}
