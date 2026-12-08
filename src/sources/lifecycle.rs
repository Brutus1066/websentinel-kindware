//! Which release lines still get fixes, and the newest release of each.
//! PHP publishes this itself; for Apache and nginx it is endoflife.date.

use serde::Deserialize;

use crate::domain::{Branch, Technology};
use crate::version::Version;

pub fn url(technology: Technology) -> &'static str {
    match technology {
        Technology::Php => "https://www.php.net/releases/branches.php",
        Technology::ApacheHttpd => "https://endoflife.date/api/v1/products/apache-http-server/",
        Technology::Nginx => "https://endoflife.date/api/v1/products/nginx/",
    }
}

#[derive(Deserialize)]
struct PhpBranch {
    branch: String,
    latest: Option<String>,
    state: Option<String>,
    security_support_end: Option<String>,
    initial_release: Option<String>,
}

#[derive(Deserialize)]
struct Product {
    result: ProductResult,
}

#[derive(Deserialize)]
struct ProductResult {
    releases: Vec<Release>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Release {
    name: String,
    is_eol: bool,
    eol_from: Option<String>,
    release_date: Option<String>,
    latest: Option<Latest>,
}

#[derive(Deserialize)]
struct Latest {
    name: String,
}

pub fn parse(technology: Technology, body: &[u8]) -> Result<Vec<Branch>, String> {
    let branches: Vec<_> = if technology == Technology::Php {
        let all: Vec<PhpBranch> = serde_json::from_slice(body).map_err(|e| e.to_string())?;
        all.into_iter()
            .filter_map(|b| {
                let supported = matches!(b.state.as_deref(), Some("stable" | "security"));
                branch(
                    b.branch,
                    b.latest?,
                    supported,
                    b.initial_release,
                    b.security_support_end,
                )
            })
            .collect()
    } else {
        let all: Product = serde_json::from_slice(body).map_err(|e| e.to_string())?;
        all.result
            .releases
            .into_iter()
            .filter_map(|r| {
                branch(
                    r.name,
                    r.latest?.name,
                    !r.is_eol,
                    r.release_date,
                    r.eol_from,
                )
            })
            .collect()
    };
    if !branches.iter().any(|b| b.supported) {
        return Err("no supported release found".into());
    }
    Ok(branches)
}

fn branch(
    name: String,
    latest: String,
    supported: bool,
    starts: Option<String>,
    ends: Option<String>,
) -> Option<Branch> {
    Version::parse(&name)?;
    Version::parse(&latest)?;
    let date = |text: Option<String>| -> Option<Option<String>> {
        let Some(text) = text else { return Some(None) };
        let day = text.get(..10)?;
        day.parse::<jiff::civil::Date>().ok()?;
        Some(Some(day.into()))
    };
    Some(Branch {
        name,
        latest,
        supported,
        starts: date(starts)?,
        ends: date(ends)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_php_calls_supported_is_supported() {
        // The last entry is how php.net really lists PHP 3.
        let body = br#"[
            {"branch":"8.4","latest":"8.4.28","state":"stable","security_support_end":"2028-12-31T00:00:00+00:00"},
            {"branch":"8.1","latest":"8.1.34","state":"eol","security_support_end":"2025-12-31T00:00:00+00:00"},
            {"branch":"4.0","latest":"4.0.6","state":null,"security_support_end":null},
            {"branch":"3.0","latest":"3.0.x (latest)","state":null,"security_support_end":null}]"#;
        let found = parse(Technology::Php, body).unwrap();
        let supported: Vec<_> = found
            .iter()
            .map(|b| (b.name.as_str(), b.supported))
            .collect();
        assert_eq!(supported, [("8.4", true), ("8.1", false), ("4.0", false)]);
        assert_eq!(found[0].ends.as_deref(), Some("2028-12-31"));
        assert!(parse(Technology::Php, b"[]").is_err());
        assert!(parse(Technology::Nginx, b"[]").is_err());
    }
}
