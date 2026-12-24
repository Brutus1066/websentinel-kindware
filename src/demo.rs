//! Synthetic data, loaded through the same code as a real sync.

use std::time::Duration;

use anyhow::Result;
use jiff::Timestamp;
use serde_json::{Value, json};

use crate::clock::Clock;
use crate::collect::Sync;
use crate::config::{Config, Site};
use crate::domain::Technology;
use crate::http::{FetchError, Response, Transport};
use crate::sources::{kev, lifecycle, vendor};
use crate::storage::Storage;

const NVD: &str = include_str!("../fixtures/demo-nvd.json");
const KEV: &str = include_str!("../fixtures/demo-kev.json");
const PHP: &str = include_str!("../fixtures/php.json");
const HTTPD: &str = include_str!("../fixtures/httpd.html");
const NGINX: &str = include_str!("../fixtures/nginx.html");

/// Answers every request from the bundled fixtures. Never uses the network.
pub struct DemoTransport;

impl Transport for DemoTransport {
    fn send(
        &self,
        url: &str,
        _headers: &[(&str, &str)],
        _body: Option<&str>,
    ) -> Result<Response, FetchError> {
        let mut status = 200;
        let body = match url {
            kev::URL => KEV.into(),
            vendor::PHP_URL => PHP.into(),
            vendor::HTTPD_URL => HTTPD.into(),
            vendor::NGINX_URL => NGINX.into(),
            _ if url == lifecycle::url(Technology::Php) => json!([
                { "branch": "8.3", "latest": "8.3.37", "state": "security",
                  "security_support_end": "2027-12-31T00:00:00+00:00" },
                { "branch": "8.2", "latest": "8.2.36", "state": "security",
                  "security_support_end": "2026-12-31T00:00:00+00:00" }])
            .to_string()
            .into(),
            _ if url == lifecycle::url(Technology::ApacheHttpd) => releases(&[("2.4", "2.4.71")]),
            _ if url == lifecycle::url(Technology::Nginx) => {
                releases(&[("1.31", "1.31.9"), ("1.30", "1.30.7")])
            }
            _ if url.starts_with("https://services.nvd.nist.gov/") => nvd(url)?,
            _ if url.starts_with("https://api.first.org/") => json!({ "data": [
                { "cve": "CVE-1900-0001", "epss": "0.42", "date": "2026-12-07" }] })
            .to_string()
            .into(),
            _ => {
                status = 404;
                Vec::new()
            }
        };
        Ok(Response {
            status,
            body,
            ..Response::default()
        })
    }
}

fn nvd(url: &str) -> Result<Vec<u8>, FetchError> {
    let mut records: Vec<Value> =
        serde_json::from_str(NVD).map_err(|e| FetchError::Malformed(e.to_string()))?;
    if let Some((_, id)) = url.split_once("cveId=") {
        records.retain(|r| r["cve"]["id"] == id);
    }
    let page = json!({
        "startIndex": 0,
        "totalResults": records.len(),
        "vulnerabilities": records,
    });
    Ok(page.to_string().into())
}

fn releases(all: &[(&str, &str)]) -> Vec<u8> {
    let list: Vec<_> = all
        .iter()
        .map(|(name, latest)| json!({ "name": name, "isEol": false, "latest": { "name": latest } }))
        .collect();
    json!({ "result": { "releases": list } }).to_string().into()
}

/// The example site for `websentinel --demo check`.
pub fn site() -> Site {
    Site {
        name: "demo shop".into(),
        php: Some("8.2.34".into()),
        nginx: Some("1.30.7".into()),
        ..Site::default()
    }
}

/// Stands still at the day the fixtures were written.
pub struct DemoClock;

impl Clock for DemoClock {
    fn now(&self) -> Timestamp {
        Timestamp::constant(1_796_644_800, 0)
    }

    fn sleep(&self, _: Duration) {}
}

/// An in-memory database filled with the synthetic data.
pub fn storage() -> Result<Storage> {
    let mut store = Storage::in_memory()?;
    let sync = Sync {
        config: &Config::default(),
        transport: &DemoTransport,
        clock: &DemoClock,
        nvd_key: None,
        progress: &|_| {},
        urgent: false,
    };
    sync.run(&mut store)?;
    Ok(store)
}
