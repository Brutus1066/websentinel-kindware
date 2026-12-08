//! The projects' lists, cve.org, EPSS and package data working together.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::time::Duration;

use jiff::Timestamp;
use serde_json::{Value, json};
use websentinel::check::{Checked, Checker};
use websentinel::clock::{Clock, days};
use websentinel::collect::{Outcome, Sync};
use websentinel::config::{Config, Site};
use websentinel::domain::Technology;
use websentinel::http::{FetchError, Response, Transport};
use websentinel::sources::{kev, lifecycle, vendor};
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

/// Answers by the start of the URL; everything else is a 404.
#[derive(Default)]
struct Server {
    answers: RefCell<BTreeMap<String, String>>,
    sent: RefCell<Vec<String>>,
}

impl Transport for Server {
    fn send(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<&str>,
    ) -> Result<Response, FetchError> {
        let request = format!("{url} {headers:?} {}", body.unwrap_or(""));
        self.sent.borrow_mut().push(request);
        let answers = self.answers.borrow();
        let found = answers.iter().find(|(prefix, _)| url.starts_with(*prefix));
        Ok(Response {
            status: if found.is_some() { 200 } else { 404 },
            body: found.map_or(Vec::new(), |(_, body)| body.clone().into_bytes()),
            ..Response::default()
        })
    }
}

const CVE: &str = "https://cveawg.mitre.org/api/cve/";

struct World {
    server: Server,
    clock: FakeClock,
    config: Config,
    store: Storage,
}

impl World {
    /// Watches nginx only, with NVD turned off.
    fn new() -> Self {
        let world = Self {
            server: Server::default(),
            clock: FakeClock(Cell::new("2026-12-07T12:00:00Z".parse().unwrap())),
            config: Config::parse(
                "schema_version = 1\n[watch]\ntechnologies = [\"nginx\"]\n[sources.nvd]\nenabled = false\n",
            )
            .unwrap(),
            store: Storage::in_memory().unwrap(),
        };
        let entry = json!({ "cveID": "CVE-1900-9999", "vendorProject": "x", "product": "x",
            "vulnerabilityName": "x", "dateAdded": "2026-11-30" });
        world.answer(kev::URL, json!({ "count": 1, "vulnerabilities": [entry] }));
        world.answer_text(vendor::NGINX_URL, include_str!("../fixtures/nginx.html"));
        world.answer(
            "https://api.first.org/",
            json!({ "data": [{ "cve": "CVE-1900-0002", "epss": "0.5", "date": "2026-12-07" }] }),
        );
        world.answer(
            lifecycle::url(Technology::Nginx),
            json!({ "result": { "releases": [
                { "name": "1.31", "isEol": false, "latest": { "name": "1.31.9" } },
                { "name": "1.30", "isEol": false, "latest": { "name": "1.30.7" } },
                { "name": "1.29", "isEol": true, "eolFrom": "2026-05-13", "latest": { "name": "1.29.8" } }
            ] } }),
        );
        world
    }

    fn answer(&self, url: &str, body: Value) {
        self.answer_text(url, &body.to_string());
    }

    fn answer_text(&self, url: &str, body: &str) {
        self.server
            .answers
            .borrow_mut()
            .insert(url.into(), body.into());
    }

    fn sync(&mut self) -> BTreeMap<&'static str, Outcome> {
        let sync = Sync {
            config: &self.config,
            transport: &self.server,
            clock: &self.clock,
            nvd_key: None,
            progress: &|_| {},
        };
        self.server.sent.borrow_mut().clear();
        let reports = sync.run(&mut self.store).unwrap();
        reports.into_iter().map(|r| (r.name, r.outcome)).collect()
    }

    fn check(&self, nginx: &str, distribution: Option<&str>) -> anyhow::Result<Checked> {
        let site = Site {
            nginx: Some(nginx.into()),
            os: Some("linux".into()),
            distribution: distribution.map(String::from),
            ..Site::default()
        };
        let checker = Checker::new(&self.config, &self.store, &self.server, &self.clock)?;
        Ok(checker.site(&site)?.remove(0))
    }

    fn requests(&self, start: &str) -> usize {
        let sent = self.server.sent.borrow();
        sent.iter().filter(|s| s.starts_with(start)).count()
    }
}

fn record(cve: &str, state: &str, score: f64) -> Value {
    json!({ "cveMetadata": { "cveId": cve, "state": state, "assignerShortName": "f5",
            "datePublished": "2026-11-20T10:00:00.000Z", "dateUpdated": "2026-11-21T10:00:00.000Z" },
        "containers": { "cna": { "title": "Title from the issuer",
            "descriptions": [{ "lang": "en", "value": "A long description." }],
            "metrics": [{ "cvssV3_1": { "version": "3.1", "vectorString": "x", "baseScore": score } }] } } })
}

fn ids(checked: &Checked) -> Vec<&str> {
    checked.affected.iter().map(|f| f.id.as_str()).collect()
}

#[test]
fn project_list_finds_flaws_and_cve_org_fills_them_in() {
    let mut world = World::new();
    world.answer(
        &format!("{CVE}CVE-1900-0002"),
        record("CVE-1900-0002", "PUBLISHED", 8.1),
    );
    let outcomes = world.sync();
    assert!(
        outcomes.values().all(|o| *o == Outcome::Complete),
        "{outcomes:?}"
    );
    let rows = world.store.advisories().unwrap();
    assert_eq!(rows.len(), 3);
    let row = rows.iter().find(|r| r.id == "CVE-1900-0002").unwrap();
    assert_eq!(
        row.title, "DEMO: use-after-free in HTTP/2",
        "the project's title wins"
    );
    assert_eq!(row.scores[0].score, 8.1);
    assert_eq!(row.likelihood, Some(0.5));
    assert_eq!(world.store.event_kinds(&row.id).unwrap(), ["new_advisory"]);
    let details = world.store.details(&row.id).unwrap().unwrap();
    assert_eq!(details.summary, "A long description.");

    // A record that is not public yet is asked for again the next day, and
    // a known one after a week.
    assert_eq!(world.requests(CVE), 3);
    world.sync();
    assert_eq!(world.requests(CVE), 0);
    world.clock.0.set(world.clock.now() + days(2));
    world.sync();
    assert_eq!(world.requests(CVE), 2);
}

#[test]
fn check_gives_the_update_that_fixes_it() {
    let mut world = World::new();
    assert!(
        world.check("1.30.6", None).is_err(),
        "no data is not safety"
    );
    world.sync();
    // CVE-1900-0012 only exists on Windows, CVE-1900-0013 has no fix.
    let old = world.check("1.30.6", None).unwrap();
    assert_eq!(ids(&old), ["CVE-1900-0002", "CVE-1900-0013"]);
    assert!(
        old.notes
            .iter()
            .any(|n| n == "UPDATE to 1.30.7, which fixes 1 of 2"),
        "{:?}",
        old.notes
    );
    assert_eq!(
        ids(&world.check("1.30.7", None).unwrap()),
        ["CVE-1900-0013"]
    );

    let unsupported = world.check("1.29.8", None).unwrap();
    assert!(unsupported.notes[0].starts_with("NO SECURITY FIXES"));
    assert!(unsupported.notes[1].starts_with("UPDATE to 1.30.7"));
}

#[test]
fn withdrawn_on_cve_org_is_no_longer_reported() {
    let mut world = World::new();
    world.sync();
    let url = format!("{CVE}CVE-1900-0013");
    world.answer(&url, record("CVE-1900-0013", "REJECTED", 5.0));
    world.clock.0.set(world.clock.now() + days(2));
    world.sync();
    assert!(ids(&world.check("1.30.7", None).unwrap()).is_empty());
    assert_eq!(
        world.store.event_kinds("CVE-1900-0013").unwrap(),
        ["new_advisory", "withdrawn"]
    );
}

#[test]
fn a_redesigned_page_is_reported_and_keeps_old_data() {
    let mut world = World::new();
    world.sync();
    world.answer_text(vendor::NGINX_URL, "<html>New design</html>");
    let outcomes = world.sync();
    assert!(matches!(outcomes["nginx.org"], Outcome::Incomplete(_)));
    assert_eq!(outcomes["lifecycle"], Outcome::Complete, "the others go on");
    assert_eq!(world.store.source("nginx.org").unwrap().health, "malformed");
    assert_eq!(world.store.advisories().unwrap().len(), 3);
}

#[test]
fn distribution_packages_use_the_distributions_fixes() {
    let mut world = World::new();
    world.sync();
    let vuln = |id: &str, fixed: &str| {
        json!({ "id": format!("DEBIAN-{id}"), "upstream": [id], "details": "From Debian",
            "affected": [{ "package": { "name": "nginx", "ecosystem": "Debian:13" },
                "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }, { "fixed": fixed }] }] }] })
    };
    world.answer(
        "https://api.osv.dev/v1/query",
        json!({ "vulns": [vuln("CVE-1900-0002", "1.26.3-3+deb13u2"), vuln("CVE-1900-0007", "1.26.3-3+deb13u3")] }),
    );
    let found = world.check("1.26.3-3+deb13u2", Some("debian-13")).unwrap();
    assert_eq!(
        ids(&found),
        ["CVE-1900-0007"],
        "the first is fixed by Debian"
    );
    assert_eq!(found.affected[0].title, "From Debian");
    assert!(found.notes[1].contains("UPDATE to 1.26.3-3+deb13u3"));
    let sent = world.server.sent.borrow().join("\n");
    assert!(sent.contains("Debian:13"));
    assert!(
        !sent.contains("1.26.3"),
        "the version must stay here: {sent}"
    );
    drop(sent);

    world.answer("https://api.osv.dev/v1/query", json!({}));
    let error = world.check("1.26.3-3", Some("debian-13")).unwrap_err();
    assert!(error.to_string().contains("does not mean it is safe"));
}
