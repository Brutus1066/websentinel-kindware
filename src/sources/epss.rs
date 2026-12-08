//! EPSS: FIRST's estimate of how likely exploitation is in the next 30 days.

use serde::Deserialize;

use crate::text::{clean, is_cve_id};

/// The API returns at most 100 rows per request.
pub const BATCH: usize = 100;

pub fn url(cves: &[String]) -> String {
    format!("https://api.first.org/data/v1/epss?cve={}", cves.join(","))
}

pub struct Likelihood {
    pub cve: String,
    pub score: f64,
    pub date: String,
}

#[derive(Deserialize)]
struct Page {
    data: Vec<Row>,
}

#[derive(Deserialize)]
struct Row {
    cve: String,
    epss: String,
    date: String,
}

pub fn parse(body: &[u8]) -> Result<Vec<Likelihood>, String> {
    let page: Page = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    page.data
        .into_iter()
        .map(|row| {
            let score = row.epss.parse().ok();
            match score.filter(|s| (0.0..=1.0).contains(s)) {
                Some(score) if is_cve_id(&row.cve) => Ok(Likelihood {
                    cve: row.cve,
                    score,
                    date: clean(&row.date, 10),
                }),
                _ => Err(format!("unexpected value for {:?}", clean(&row.cve, 40))),
            }
        })
        .collect()
}
