//! Whole syncs against scripted responses. No network, no waiting.

use std::cell::{Cell, RefCell};
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use websentinel::clock::{Clock, days};
use websentinel::collect::{Outcome, SourceReport, Sync};
use websentinel::config::Config;
use websentinel::http::{FetchError, Response, Transport};
use websentinel::sources::kev;
use websentinel::storage::Storage;

struct FakeClock(Cell<Timestamp>);

impl Clock for FakeClock {
    fn now(&self) -> Timestamp {
        self.0.get()
    }
    fn sleep(&self, duration: Duration) {
        self.0.set(self.0.get() + duration);
    }
}

type Handler = Box<dyn Fn(&str) -> Response>;

/// Records every URL and answers through a replaceable function.
struct Server {
    nvd: RefCell<Handler>,
    kev: RefCell<Value>,
    seen: RefCell<Vec<String>>,
}

impl Transport for Server {
    fn send(&self, url: &str, _: &[(&str, &str)], _: Option<&str>) -> Result<Response, FetchError> {
        self.seen.borrow_mut().push(url.to_string());
        if url == kev::URL {
            return Ok(ok(&self.kev.borrow()));
        }
        Ok((self.nvd.borrow())(url))
    }
}

struct World {
    server: Server,
    clock: FakeClock,
    config: Config,
    store: Storage,
}

impl World {
    /// Watches PHP only, which NVD is asked about with two queries.
    fn new(nvd: impl Fn(&str) -> Response + 'static) -> Self {
        let start = "2026-12-01T00:00:00Z".parse().unwrap();
        let mut text = "schema_version = 1\n[watch]\ntechnologies = [\"php\"]\n".to_string();
        for off in ["projects", "cve", "epss", "lifecycle"] {
            text += &format!("[sources.{off}]\nenabled = false\n");
        }
        Self {
            server: Server {
                nvd: RefCell::new(Box::new(nvd)),
                kev: RefCell::new(catalogue(&[("CVE-1900-9999", "Other", "Other")])),
                seen: RefCell::default(),
            },
            clock: FakeClock(Cell::new(start)),
            config: Config::parse(&text).unwrap(),
            store: Storage::in_memory().unwrap(),
        }
    }

    fn serve(&self, nvd: impl Fn(&str) -> Response + 'static) {
        *self.server.nvd.borrow_mut() = Box::new(nvd);
        self.server.seen.borrow_mut().clear();
    }

    fn sync(&mut self) -> Vec<SourceReport> {
        let sync = Sync {
            config: &self.config,
            transport: &self.server,
            clock: &self.clock,
            nvd_key: None,
            progress: &|_| {},
            urgent: false,
        };
        sync.run(&mut self.store).unwrap()
    }

    fn sync_nvd(&mut self) -> SourceReport {
        self.sync().pop().unwrap()
    }

    fn pass(&self, time: SignedDuration) {
        self.clock.0.set(self.clock.0.get() + time);
    }

    fn ids(&self) -> Vec<String> {
        let rows = self.store.advisories().unwrap();
        let mut ids: Vec<_> = rows.into_iter().map(|r| r.id).collect();
        ids.sort();
        ids
    }

    fn events(&self, cve: &str) -> Vec<String> {
        self.store.event_kinds(cve).unwrap()
    }
}

fn ok(body: &Value) -> Response {
    Response {
        status: 200,
        body: body.to_string().into_bytes(),
        ..Response::default()
    }
}

fn status(status: u16) -> Response {
    Response {
        status,
        ..Response::default()
    }
}

fn catalogue(entries: &[(&str, &str, &str)]) -> Value {
    let list: Vec<_> = entries
        .iter()
        .map(|(cve, vendor, product)| {
            json!({ "cveID": cve, "vendorProject": vendor, "product": product,
                    "vulnerabilityName": "Test", "dateAdded": "2026-11-30" })
        })
        .collect();
    json!({ "count": list.len(), "vulnerabilities": list })
}

fn php(cve: &str, score: f64) -> Value {
    json!({ "cve": {
        "id": cve,
        "published": "2026-11-20T00:00:00.000",
        "lastModified": "2026-11-21T00:00:00.000",
        "vulnStatus": "Received",
        "descriptions": [{ "lang": "en", "value": "Test \u{1b}[31mflaw" }],
        "affected": [{ "source": "v", "affectedData": [{ "vendor": "PHP Group", "product": "PHP",
            "versions": [{ "version": "8.2.0", "lessThan": "8.2.9", "status": "affected" }] }] }],
        "metrics": { "cvssMetricV31": [{ "source": "v", "cvssData": {
            "version": "3.1", "vectorString": "x", "baseScore": score } }] }
    } })
}

fn parameter(url: &str, name: &str) -> Option<String> {
    let (_, query) = url.split_once('?')?;
    let mut pairs = query.split('&').filter_map(|p| p.split_once('='));
    pairs.find(|(k, _)| *k == name).map(|(_, v)| v.to_string())
}

fn index(url: &str) -> usize {
    parameter(url, "startIndex").map_or(0, |v| v.parse().unwrap())
}

/// Serves `records`, `size` at a time, to every query.
fn pages(records: Vec<Value>, size: usize) -> impl Fn(&str) -> Response {
    move |url| {
        let mut matching = records.clone();
        if let Some(id) = parameter(url, "cveId") {
            matching.retain(|r| r["cve"]["id"] == id.as_str());
        }
        let start = index(url);
        let page: Vec<_> = matching.iter().skip(start).take(size).collect();
        ok(&json!({ "startIndex": start, "totalResults": matching.len(), "vulnerabilities": page }))
    }
}

fn three() -> Vec<Value> {
    vec![
        php("CVE-1900-0001", 9.8),
        php("CVE-1900-0002", 7.0),
        php("CVE-1900-0003", 5.0),
    ]
}

#[test]
fn repeated_records_create_one_advisory_and_one_event() {
    // Both PHP queries return the same records, and we sync twice.
    let mut world = World::new(pages(three(), 2));
    let first = world.sync_nvd();
    assert_eq!(first.outcome, Outcome::Complete);
    assert_eq!(first.counts.new, 3);
    world.pass(SignedDuration::from_hours(1));
    let second = world.sync_nvd();
    assert_eq!((second.counts.new, second.counts.changed), (0, 0));
    assert_eq!(world.ids().len(), 3);
    assert_eq!(world.events("CVE-1900-0001"), ["new_advisory"]);
    let title = &world.store.advisories().unwrap()[0].title;
    assert!(!title.contains('\u{1b}'));
}

#[test]
fn interrupted_window_resumes_at_the_next_page() {
    let serve = pages(three(), 1);
    let mut world = World::new(move |url| match index(url) {
        2 => status(503),
        _ => serve(url),
    });
    let report = world.sync_nvd();
    assert!(matches!(report.outcome, Outcome::Incomplete(_)));
    assert_eq!(world.ids().len(), 2, "pages before the failure are kept");
    let source = world.store.source("nvd").unwrap();
    assert_eq!(source.health, "unavailable");
    assert_eq!(source.last_success, None);
    let window = |world: &World| {
        let seen = world.server.seen.borrow();
        let url = seen.iter().find(|u| u.contains("keywordSearch")).unwrap();
        (index(url), parameter(url, "lastModEndDate"))
    };
    let (_, end) = window(&world);

    world.pass(SignedDuration::from_hours(5));
    world.serve(pages(three(), 1));
    assert_eq!(world.sync_nvd().outcome, Outcome::Complete);
    assert_eq!(window(&world), (2, end), "same window, third page");
    assert_eq!(world.ids().len(), 3);
    assert_eq!(world.events("CVE-1900-0001"), ["new_advisory"]);
}

#[test]
fn window_restarts_when_records_shift() {
    // After the first page a record leaves the window, so the next page
    // would silently skip CVE-1900-0002.
    let calls = Cell::new(0);
    let (before, after) = (pages(three(), 1), pages(three()[1..].to_vec(), 1));
    let mut world = World::new(move |url| {
        calls.set(calls.get() + 1);
        if calls.get() == 1 {
            before(url)
        } else {
            after(url)
        }
    });
    assert_eq!(world.sync_nvd().outcome, Outcome::Complete);
    assert_eq!(world.ids().len(), 3);
}

#[test]
fn next_sync_overlaps_the_last_one() {
    let mut world = World::new(pages(vec![], 10));
    world.sync();
    world.pass(days(200));
    world.serve(pages(vec![], 10));
    world.sync();
    let seen = world.server.seen.borrow();
    let starts: Vec<_> = seen
        .iter()
        .filter(|u| u.contains("keywordSearch"))
        .filter_map(|u| parameter(u, "lastModStartDate"))
        .collect();
    assert_eq!(starts.len(), 2, "200 days do not fit in one NVD window");
    assert!(starts[0].starts_with("2026-11-30T22"), "{}", starts[0]);
}

#[test]
fn unreadable_record_is_reported_and_retried() {
    let bad = json!({ "cve": { "id": "CVE-1900-0009" } });
    let mut world = World::new(pages(vec![bad, php("CVE-1900-0001", 9.0)], 10));
    assert!(matches!(world.sync_nvd().outcome, Outcome::Incomplete(_)));
    assert_eq!(world.ids(), ["CVE-1900-0001"], "the readable one is kept");
    assert_eq!(world.store.source("nvd").unwrap().health, "malformed");

    world.serve(pages(
        vec![php("CVE-1900-0009", 8.0), php("CVE-1900-0001", 9.0)],
        10,
    ));
    world.pass(days(3));
    assert_eq!(world.sync_nvd().outcome, Outcome::Complete);
    let seen = world.server.seen.borrow();
    let start = seen
        .iter()
        .find_map(|u| parameter(u, "lastModStartDate"))
        .unwrap();
    assert!(start.starts_with("2026-11-04"), "{start}");
    drop(seen);
    assert_eq!(world.ids().len(), 2);
}

#[test]
fn garbage_and_rate_limits_are_told_apart() {
    let mut world = World::new(|_| Response {
        status: 200,
        body: b"<html>".to_vec(),
        ..Response::default()
    });
    world.sync();
    assert_eq!(world.store.source("nvd").unwrap().health, "malformed");

    world.serve(|_| Response {
        status: 429,
        retry_after: Some(Duration::from_secs(1800)),
        ..Response::default()
    });
    world.sync();
    assert_eq!(world.store.source("nvd").unwrap().health, "rate_limited");

    // Until then NVD is left alone, and the sync still counts as incomplete.
    world.serve(pages(three(), 10));
    assert!(matches!(world.sync_nvd().outcome, Outcome::Incomplete(_)));
    assert_eq!(*world.server.seen.borrow(), [kev::URL]);
    world.pass(SignedDuration::from_mins(31));
    assert_eq!(world.sync_nvd().outcome, Outcome::Complete);
}

#[test]
fn unrelated_products_are_ignored() {
    let mut forum = php("CVE-1900-0001", 9.8);
    forum["cve"]["affected"][0]["affectedData"][0]["product"] = json!("PHP Forum");
    let mut surroundings = php("CVE-1900-0002", 9.8);
    surroundings["cve"]["affected"] = json!([]);
    surroundings["cve"]["configurations"] = json!([{ "operator": "AND", "nodes": [
        { "cpeMatch": [{ "vulnerable": true, "criteria": "cpe:2.3:a:example:forum:*" }] },
        { "cpeMatch": [{ "vulnerable": false, "criteria": "cpe:2.3:a:php:php:*" }] }] }]);
    let mut world = World::new(pages(vec![forum, surroundings], 10));
    let report = world.sync_nvd();
    assert_eq!(report.counts.new, 0);
    assert!(world.ids().is_empty());
}

#[test]
fn changes_and_withdrawal_are_recorded() {
    let mut world = World::new(pages(vec![php("CVE-1900-0001", 5.0)], 10));
    world.sync();

    let mut raised = php("CVE-1900-0001", 9.0);
    raised["cve"]["lastModified"] = json!("2026-12-01T00:00:00.000");
    world.serve(pages(vec![raised], 10));
    world.pass(days(1));
    assert_eq!(world.sync_nvd().counts.changed, 1);

    // Searches no longer find a withdrawn record; only a direct lookup does.
    let rejected = json!({ "cve": {
        "id": "CVE-1900-0001", "published": "2026-11-20T00:00:00.000",
        "lastModified": "2026-12-03T00:00:00.000", "vulnStatus": "Rejected",
        "descriptions": [{ "lang": "en", "value": "Rejected reason: test" }] } });
    let (lookup, nothing) = (pages(vec![rejected], 10), pages(vec![], 10));
    world.serve(move |url| {
        if url.contains("cveId=") {
            lookup(url)
        } else {
            nothing(url)
        }
    });
    world.pass(days(8));
    world.sync();
    assert_eq!(
        world.events("CVE-1900-0001"),
        ["new_advisory", "score_changed", "withdrawn"]
    );
    let row = &world.store.advisories().unwrap()[0];
    assert!(row.rejected);
    assert_eq!(row.scores[0].score, 9.0, "earlier facts stay visible");
    assert_eq!(row.technologies, ["php"]);
    assert!(!row.title.contains("Rejected"));
}

#[test]
fn old_exploited_flaws_are_tracked_and_filled_in() {
    // Only a direct lookup finds it: it is far older than the backfill.
    let (lookup, nothing) = (
        pages(vec![php("CVE-1900-0001", 6.0)], 10),
        pages(vec![], 10),
    );
    let mut world = World::new(move |url| {
        if url.contains("cveId=") {
            lookup(url)
        } else {
            nothing(url)
        }
    });
    *world.server.kev.borrow_mut() = catalogue(&[
        ("CVE-1900-0001", "PHP", "FastCGI Process Manager (FPM)"),
        ("CVE-1900-0002", "PHP", "PHPMailer"),
    ]);
    world.sync();
    assert_eq!(world.ids(), ["CVE-1900-0001"]);
    let row = &world.store.advisories().unwrap()[0];
    assert_eq!(row.kev_added.as_deref(), Some("2026-11-30"));
    assert_eq!(row.scores[0].score, 6.0);
    assert_eq!(world.events("CVE-1900-0001"), ["new_advisory"]);
}

#[test]
fn exploitation_confirmed_later_is_an_event() {
    let mut world = World::new(pages(three(), 10));
    world.sync();
    *world.server.kev.borrow_mut() = catalogue(&[("CVE-1900-0003", "PHP Group", "PHP")]);
    world.sync();
    world.sync();
    assert_eq!(
        world.events("CVE-1900-0003"),
        ["new_advisory", "exploitation_confirmed"]
    );
}

#[test]
fn damaged_catalogue_does_not_erase_warnings() {
    let mut world = World::new(pages(three(), 10));
    *world.server.kev.borrow_mut() = catalogue(&[("CVE-1900-0001", "PHP Group", "PHP")]);
    world.sync();
    *world.server.kev.borrow_mut() = json!({ "count": 1800, "vulnerabilities": [] });
    let reports = world.sync();
    assert!(matches!(reports[0].outcome, Outcome::Incomplete(_)));
    assert_eq!(reports[1].outcome, Outcome::Complete, "NVD still runs");
    let rows = world.store.advisories().unwrap();
    assert!(rows.iter().any(|r| r.kev_added.is_some()));
}

#[test]
fn old_success_becomes_stale() {
    let mut world = World::new(pages(vec![], 10));
    world.sync();
    let source = world.store.source("nvd").unwrap();
    let now = world.clock.now();
    assert_eq!(source.health_at(now, 24), "ok");
    assert_eq!(
        source.health_at(now + SignedDuration::from_hours(25), 24),
        "stale"
    );
}

#[test]
fn one_missing_project_does_not_hide_the_others() {
    let notice = json!([{ "ghsa_id": "GHSA-real", "severity": "high",
        "published_at": "2026-11-30T00:00:00Z" }]);
    let mut world = World::new(move |url| {
        if url.contains("/a/missing/") {
            status(404)
        } else if url.contains("/a/real/") {
            ok(&notice)
        } else {
            ok(&json!({ "totalResults": 0, "vulnerabilities": [] }))
        }
    });
    world.config.watch.repositories = vec!["a/missing".into(), "a/real".into()];
    let report = world.sync().pop().unwrap();
    assert_eq!(report.name, "github");
    let Outcome::Incomplete(why) = report.outcome else {
        panic!("a missing project must be reported");
    };
    assert!(why.contains("a/missing"), "{why}");
    let saved = world
        .store
        .notices(&world.config.watch.repositories)
        .unwrap();
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0].id, "GHSA-real");
}
