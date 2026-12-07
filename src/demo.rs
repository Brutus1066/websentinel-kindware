//! Synthetic data, loaded through the same code as a real sync.

use std::time::Duration;

use anyhow::Result;
use chrono::{DateTime, Utc};
use serde_json::{Value, json};

use crate::clock::Clock;
use crate::collect::Sync;
use crate::config::Config;
use crate::http::{FetchError, Response, Transport};
use crate::sources::kev;
use crate::storage::Storage;

const NVD: &str = include_str!("../fixtures/demo-nvd.json");
const KEV: &str = include_str!("../fixtures/demo-kev.json");

/// Answers every request from the bundled fixtures. Never uses the network.
struct DemoTransport;

impl Transport for DemoTransport {
    fn get(&self, url: &str, _headers: &[(&str, &str)]) -> Result<Response, FetchError> {
        let body = if url == kev::URL {
            KEV.into()
        } else {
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
            page.to_string().into_bytes()
        };
        Ok(Response {
            status: 200,
            body,
            ..Response::default()
        })
    }
}

struct NoWaiting;

impl Clock for NoWaiting {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }

    fn sleep(&self, _: Duration) {}
}

/// An in-memory database filled with the synthetic data.
pub fn storage() -> Result<Storage> {
    let mut store = Storage::in_memory()?;
    let sync = Sync {
        config: &Config::default(),
        transport: &DemoTransport,
        clock: &NoWaiting,
        nvd_key: None,
        progress: &|_| {},
    };
    sync.run(&mut store)?;
    Ok(store)
}
