//! Runs a sync: fetch, normalise, store, and remember how far we got.

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::Result;
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};

use crate::clock::{Clock, days};
use crate::config::{Config, project_feed};
use crate::domain::Technology;
use crate::http::{FetchError, Fetcher, Transport};
use crate::products::{self, Query};
use crate::sources::{cve, epss, github, kev, lifecycle, nvd, vendor};
use crate::storage::{Counts, Storage};
use crate::text::clean;

/// Windows overlap, in case NVD publishes a change late.
const OVERLAP: SignedDuration = SignedDuration::from_hours(2);
/// Individual NVD lookups per sync, without and with a key.
const REFRESH_LIMIT: [u32; 2] = [20, 200];
const CVE_LIMIT: u32 = 500;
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
    /// CISA and the projects go first, so that NVD and cve.org can fill in
    /// the advisories they find.
    pub fn run(&self, store: &mut Storage) -> Result<Vec<SourceReport>> {
        let feeds = self.config.feeds().into_iter();
        feeds
            .filter(|(_, enabled, _)| *enabled)
            .map(|(name, _, _)| self.source(store, name))
            .collect()
    }

    fn source(&self, store: &mut Storage, name: &'static str) -> Result<SourceReport> {
        let mut counts = Counts::default();
        let now = self.clock.now();
        if let Some(at) = store.source(name)?.next_retry
            && at > now
        {
            let minutes = at.duration_since(now).as_mins() + 1;
            let why = format!("skipped, the source asked us to wait {minutes} more min");
            return Ok(SourceReport {
                name,
                outcome: Outcome::Incomplete(why),
                counts,
            });
        }

        let result = match name {
            "kev" => self.kev(store, &mut counts),
            "nvd" => self.nvd(store, &mut counts),
            "cve" => self.cve(store, &mut counts),
            "epss" => self.epss(store),
            "lifecycle" => self.lifecycle(store),
            "github" => self.github(store),
            _ => self.project(store, name, &mut counts),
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

    /// A misspelt or renamed project must not hide the news of the others.
    fn github(&self, store: &mut Storage) -> Result<(), Stop> {
        let fetcher = Fetcher::new(self.transport, self.clock, Duration::from_secs(1));
        let mut failed = None;
        for repository in &self.config.watch.repositories {
            (self.progress)(&format!("{repository}: advisories on GitHub"));
            let notices = fetcher
                .get(&github::url(repository), &[])
                .and_then(|response| {
                    github::parse(repository, &response.body).map_err(FetchError::Malformed)
                });
            match notices {
                Ok(notices) => store.replace_notices(repository, &notices)?,
                // No use asking for the rest.
                Err(error @ FetchError::RateLimited { .. }) => return Err(error.into()),
                Err(error) => {
                    let named = format!("{repository}: {error}");
                    failed.get_or_insert(FetchError::Malformed(named));
                }
            }
        }
        failed.map_or(Ok(()), |error| Err(error.into()))
    }

    fn project(
        &self,
        store: &mut Storage,
        name: &'static str,
        counts: &mut Counts,
    ) -> Result<(), Stop> {
        let Some(technology) = Technology::ALL
            .into_iter()
            .find(|t| project_feed(*t) == name)
        else {
            return Err(anyhow::anyhow!("unknown source {name}").into());
        };
        (self.progress)(&format!("{name}: the project's own list"));
        let url = match technology {
            Technology::Php => vendor::PHP_URL,
            Technology::ApacheHttpd => vendor::HTTPD_URL,
            Technology::Nginx => vendor::NGINX_URL,
        };
        let cursor: ProjectCursor = store.cursor(name)?;
        // A newer WebSentinel may understand more of the same page.
        let version = env!("CARGO_PKG_VERSION");
        let etag = cursor.etag.filter(|_| cursor.read_by == version);
        let headers: Vec<_> = etag.iter().map(|e| ("If-None-Match", e.as_str())).collect();
        let fetcher = Fetcher::new(self.transport, self.clock, Duration::from_secs(1));
        let response = fetcher.get(url, &headers)?;
        if response.status == 304 && etag.is_some() {
            return Ok(());
        }
        let page = String::from_utf8_lossy(&response.body);
        let mut found = match technology {
            Technology::Php => vendor::php(&response.body),
            Technology::ApacheHttpd => vendor::httpd(&page),
            Technology::Nginx => vendor::nginx(&page),
        }
        .map_err(FetchError::Malformed)?;
        // GitHub gives the newest 100. Past that, ask for the oldest as well.
        if technology == Technology::Php && vendor::php_page_is_full(&response.body) {
            let oldest = fetcher.get(&format!("{url}&direction=asc"), &[])?;
            found.extend(vendor::php(&oldest.body).map_err(FetchError::Malformed)?);
        }
        let cursor = ProjectCursor {
            etag: response.etag,
            read_by: version.into(),
        };
        let now = self.clock.now();
        counts.add(store.save(name, &found, &[technology], Some(&cursor), now)?);
        Ok(())
    }

    fn cve(&self, store: &mut Storage, counts: &mut Counts) -> Result<(), Stop> {
        let queue = store.cve_queue(self.clock.now(), CVE_LIMIT)?;
        if queue.is_empty() {
            return Ok(());
        }
        let total = queue.len();
        let watched = self.config.watch.technologies();
        let fetcher = Fetcher::new(self.transport, self.clock, Duration::from_millis(100));
        let mut malformed = 0;
        for (index, id) in queue.iter().enumerate() {
            if index % 100 == 0 {
                (self.progress)(&format!("cve.org: {total} records, {index} done"));
            }
            let Some(url) = cve::url(id) else { continue };
            let response = fetcher.get(&url, &[]);
            let now = self.clock.now();
            match response {
                // Reserved, but not public yet.
                Err(FetchError::Malformed(m)) if m == "HTTP 404" => {}
                Err(error) => return Err(error.into()),
                Ok(response) => match cve::parse(&response.body) {
                    Ok(record) if record.cve == *id => {
                        let none = None::<&ProjectCursor>;
                        counts.add(store.save("cve", &[record], &watched, none, now)?);
                    }
                    _ => malformed += 1,
                },
            }
            store.mark_cve_checked(id, now)?;
        }
        if malformed > 0 {
            let message = format!("{malformed} records could not be read");
            return Err(FetchError::Malformed(message).into());
        }
        Ok(())
    }

    fn epss(&self, store: &mut Storage) -> Result<(), Stop> {
        (self.progress)("EPSS exploitation estimates");
        let fetcher = Fetcher::new(self.transport, self.clock, Duration::from_secs(1));
        let ids: Vec<_> = store.advisories()?.into_iter().map(|a| a.id).collect();
        for batch in ids.chunks(epss::BATCH) {
            let response = fetcher.get(&epss::url(batch), &[])?;
            let rows = epss::parse(&response.body).map_err(FetchError::Malformed)?;
            store.save_likelihoods(&rows)?;
        }
        Ok(())
    }

    fn lifecycle(&self, store: &mut Storage) -> Result<(), Stop> {
        (self.progress)("Supported releases");
        let fetcher = Fetcher::new(self.transport, self.clock, Duration::from_secs(1));
        for technology in self.config.watch.technologies() {
            let response = fetcher.get(lifecycle::url(technology), &[])?;
            let branches = lifecycle::parse(technology, &response.body)
                .map_err(|e| FetchError::Malformed(format!("{}: {e}", technology.key())))?;
            store.replace_branches(technology, &branches)?;
        }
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

        let queue =
            store.refresh_queue(target, REFRESH_LIMIT[usize::from(self.nvd_key.is_some())])?;
        if !queue.is_empty() {
            (self.progress)(&format!("NVD: {} individual lookups", queue.len()));
        }
        for cve in queue {
            let mut page = client.page(&nvd::cve_url(&cve))?;
            malformed += page.malformed;
            page.candidates.retain(|c| c.cve == cve);
            let now = self.clock.now();
            let none = None::<&NvdCursor>;
            counts.add(store.save("nvd", &page.candidates, &watched, none, now)?);
            store.mark_checked(&cve, now)?;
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
struct ProjectCursor {
    etag: Option<String>,
    read_by: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct NvdCursor {
    queries: BTreeMap<String, Position>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Position {
    /// Everything modified up to here has been stored.
    through: Option<Timestamp>,
    /// A window that was started but not finished.
    pending: Option<Window>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Window {
    start: Timestamp,
    end: Timestamp,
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
    target: Timestamp,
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
        through: Option<Timestamp>,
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
            counts.add(store.save("nvd", &page.candidates, self.watched, Some(&*cursor), now)?);
            if done {
                return Ok(window);
            }
        }
    }

    fn next_window(&self, through: Option<Timestamp>) -> Window {
        let backfill = days(self.sync.config.watch.initial_backfill_days.into());
        let start = match through {
            Some(through) => through.min(self.target) - OVERLAP,
            None => self.target - backfill,
        };
        Window {
            start,
            end: self.target.min(start + days(nvd::MAX_WINDOW_DAYS)),
            next: 0,
            total: None,
            malformed: 0,
        }
    }
}
