//! CISA Known Exploited Vulnerabilities catalogue.

use serde::Deserialize;

use crate::domain::KevEntry;
use crate::products;
use crate::text::{clean, is_cve_id};

pub const URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

#[derive(Deserialize)]
struct Catalogue {
    count: usize,
    vulnerabilities: Vec<Raw>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Raw {
    #[serde(rename = "cveID")]
    cve_id: String,
    vendor_project: String,
    product: String,
    vulnerability_name: String,
    date_added: String,
    #[serde(default)]
    short_description: String,
    #[serde(default)]
    required_action: String,
    #[serde(default)]
    due_date: Option<String>,
    #[serde(default)]
    known_ransomware_campaign_use: Option<String>,
}

/// All or nothing. The catalogue replaces the stored one, so accepting a
/// damaged copy would quietly drop "known exploited" warnings.
pub fn parse(body: &[u8]) -> Result<Vec<KevEntry>, String> {
    let catalogue: Catalogue = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    let found = catalogue.vulnerabilities.len();
    if found == 0 || found != catalogue.count {
        return Err(format!(
            "catalogue is incomplete: {found} of {} entries",
            catalogue.count
        ));
    }
    catalogue.vulnerabilities.into_iter().map(entry).collect()
}

fn entry(raw: Raw) -> Result<KevEntry, String> {
    let cve = raw.cve_id.trim().to_string();
    if !is_cve_id(&cve) {
        return Err(format!("invalid CVE id {:?}", clean(&cve, 40)));
    }
    let ransomware = raw.known_ransomware_campaign_use;
    Ok(KevEntry {
        product: products::from_kev(&raw.vendor_project, &raw.product),
        cve,
        name: clean(&raw.vulnerability_name, 200),
        description: clean(&raw.short_description, 4000),
        date_added: clean(&raw.date_added, 32),
        due_date: raw.due_date.map(|d| clean(&d, 32)),
        required_action: clean(&raw.required_action, 2000),
        ransomware: clean(ransomware.as_deref().unwrap_or("Unknown"), 32),
    })
}
