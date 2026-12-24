//! What `watch` says, and that it says it once. No network.

use std::cell::Cell;

use jiff::Timestamp;
use websentinel::check::Subject;
use websentinel::clock::Clock;
use websentinel::config::{Config, Site};
use websentinel::demo::{self, DemoClock, DemoTransport};
use websentinel::notify::{self, Channel, Target};
use websentinel::sources::github::Notice;
use websentinel::storage::Storage;

fn config() -> Config {
    // Old enough to have a flaw that is marked as exploited.
    let site = Site {
        php: Some("8.2.33".into()),
        nginx: Some("1.30.6".into()),
        ..demo::site()
    };
    Config {
        sites: vec![site],
        ..Config::default()
    }
}

fn round(config: &Config, store: &mut Storage, channels: &[Channel]) -> (bool, String) {
    let mut out = Vec::new();
    let sites = config.sites.iter();
    let targets: Vec<Target> = sites
        .map(|site| (site.name.clone(), Subject::from_site(site)))
        .collect();
    let delivered = notify::round(
        config,
        &targets,
        store,
        &DemoTransport,
        &DemoClock,
        channels,
        &mut out,
    )
    .unwrap();
    (delivered, String::from_utf8(out).unwrap())
}

#[test]
fn news_is_told_once() {
    let mut store = demo::storage().unwrap();
    let (delivered, first) = round(&config(), &mut store, &[Channel::Screen]);
    assert!(delivered);
    assert!(first.contains("demo shop, php 8.2.33"), "{first}");
    assert!(first.contains("BEING EXPLOITED: CVE-1900-0002"), "{first}");
    assert!(first.contains("UPDATE to 8.2.36"), "{first}");
    // Titles from a source never reach the message.
    assert!(!first.contains("DEMO:"), "{first}");

    let (_, again) = round(&config(), &mut store, &[Channel::Screen]);
    assert_eq!(again, "Nothing new.\n");
}

#[test]
fn a_failed_channel_is_tried_again_and_gets_no_site_names() {
    let mut store = demo::storage().unwrap();
    let webhook = |url: Option<&str>| Channel::Webhook {
        url: url.map(String::from),
        format: websentinel::config::WebhookFormat::Text,
        site_names: false,
    };
    // Refused before any connection: not HTTPS.
    let bad = webhook(Some("http://example.com/secret-token"));
    for _ in 0..2 {
        let (delivered, out) = round(&config(), &mut store, std::slice::from_ref(&bad));
        assert!(!delivered);
        assert!(out.contains("will try again"), "{out}");
        assert!(!out.contains("secret-token"), "{out}");
    }

    // A listener on this computer shows what would be sent.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/hook", listener.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        use std::io::{Read, Write};
        let (mut stream, _) = listener.accept().unwrap();
        let mut got = Vec::new();
        let mut part = [0; 4096];
        loop {
            let n = stream.read(&mut part).unwrap();
            got.extend_from_slice(&part[..n]);
            let text = String::from_utf8_lossy(&got).into_owned();
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let head = head.to_lowercase();
                let length = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length: "))
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(0);
                if body.len() >= length || n == 0 {
                    stream
                        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                        .unwrap();
                    return text;
                }
            }
        }
    });
    let channel = webhook(Some(&url));
    let (delivered, _) = round(&config(), &mut store, std::slice::from_ref(&channel));
    assert!(delivered);
    let sent = server.join().unwrap();
    assert!(sent.contains("site 1, php 8.2.33"), "{sent}");
    assert!(!sent.contains("demo shop"), "{sent}");

    // Delivered, so quiet from now on, even with the listener gone.
    let (delivered, out) = round(&config(), &mut store, std::slice::from_ref(&channel));
    assert!(delivered && out.is_empty(), "{out}");
}

#[test]
fn watched_projects_bring_recent_advisories_only() {
    let mut config = Config::default();
    config.watch.repositories = vec!["owner/app".into()];
    let mut store = demo::storage().unwrap();
    let notice = |id: &str, published: &str| Notice {
        repository: "owner/app".into(),
        id: id.into(),
        cve: None,
        severity: "HIGH".into(),
        summary: "@everyone".into(),
        published: published.into(),
    };
    let today = DemoClock.now().to_string();
    store
        .replace_notices(
            "owner/app",
            &[
                notice("GHSA-new", &today[..10]),
                notice("GHSA-old", "2001-01-01"),
            ],
        )
        .unwrap();
    let (_, out) = round(&config, &mut store, &[Channel::Screen]);
    assert!(out.contains("owner/app: new HIGH advisory"), "{out}");
    assert!(out.contains("GHSA-new"), "{out}");
    assert!(!out.contains("GHSA-old"), "{out}");
    assert!(!out.contains("@everyone"), "{out}");
}

#[test]
fn a_busy_project_gets_one_line() {
    let mut config = Config::default();
    config.watch.repositories = vec!["owner/app".into()];
    let mut store = demo::storage().unwrap();
    let today = DemoClock.now().to_string();
    let notices: Vec<_> = ["HIGH", "LOW", "LOW"]
        .iter()
        .enumerate()
        .map(|(n, severity)| Notice {
            repository: "owner/app".into(),
            id: format!("GHSA-{n}"),
            cve: None,
            severity: (*severity).into(),
            summary: String::new(),
            published: today[..10].into(),
        })
        .collect();
    store.replace_notices("owner/app", &notices).unwrap();
    let (_, out) = round(&config, &mut store, &[Channel::Screen]);
    let line = "owner/app: 3 new advisories (1 high, 2 low).";
    assert!(out.contains(line), "{out}");
    assert!(!out.contains("GHSA-"), "{out}");
}

#[test]
fn old_data_is_reported_rather_than_silence() {
    struct Later(Cell<i64>);
    impl Clock for Later {
        fn now(&self) -> Timestamp {
            DemoClock.now() + jiff::SignedDuration::from_hours(self.0.get())
        }
        fn sleep(&self, _: std::time::Duration) {}
    }
    let mut store = demo::storage().unwrap();
    let clock = Later(Cell::new(24 * 30));
    let mut out = Vec::new();
    notify::round(
        &Config::default(),
        &[],
        &mut store,
        &DemoTransport,
        &clock,
        &[Channel::Screen],
        &mut out,
    )
    .unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("is out of date"), "{out}");
}

#[test]
fn a_site_that_cannot_be_checked_is_news() {
    let mut config = config();
    config.sites[0].php = Some("not a version".into());
    let mut store = demo::storage().unwrap();
    let (complete, out) = round(&config, &mut store, &[Channel::Screen]);
    assert!(!complete);
    assert!(
        out.contains("Warning: demo shop could not be checked"),
        "{out}"
    );
    // Once a day is enough, but the round still counts as incomplete.
    let (complete, out) = round(&config, &mut store, &[Channel::Screen]);
    assert!(!complete);
    assert!(out.contains("Nothing new."), "{out}");
}

/// Shows a real notification, so it only runs when asked for:
/// `cargo test --test watch -- --ignored`
#[test]
#[ignore]
fn desktop_notification() {
    let mut store = demo::storage().unwrap();
    let (delivered, out) = round(&config(), &mut store, &[Channel::Desktop]);
    assert!(delivered, "{out}");
}
