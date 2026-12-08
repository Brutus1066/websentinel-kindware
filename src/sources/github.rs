//! Security advisories that the projects you name publish on GitHub. Only the
//! advisory list is read: no code, files or search results.

use serde::Deserialize;

use crate::text::clean;

/// The last ones published. GitHub's own order is by the day the draft was
/// started, which can be months earlier.
pub fn url(repository: &str) -> String {
    format!(
        "https://api.github.com/repos/{repository}/security-advisories?per_page=100&sort=published"
    )
}

/// `owner/name`, in the characters GitHub allows, so it cannot change which
/// address is asked.
pub fn is_repository(text: &str) -> bool {
    let part = |p: &str| {
        !p.is_empty()
            && p.len() <= 100
            && p != "."
            && p != ".."
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    };
    text.split_once('/')
        .is_some_and(|(owner, name)| part(owner) && part(name))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub repository: String,
    pub id: String,
    pub cve: Option<String>,
    pub severity: String,
    pub summary: String,
    /// `YYYY-MM-DD`
    pub published: String,
}

impl Notice {
    pub fn url(&self) -> String {
        format!(
            "https://github.com/{}/security/advisories/{}",
            self.repository, self.id
        )
    }
}

#[derive(Deserialize)]
struct Raw {
    ghsa_id: String,
    cve_id: Option<String>,
    severity: Option<String>,
    summary: Option<String>,
    published_at: Option<String>,
    withdrawn_at: Option<String>,
}

pub fn parse(repository: &str, body: &[u8]) -> Result<Vec<Notice>, String> {
    let all: Vec<Raw> = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    let mut found = Vec::new();
    for raw in all {
        let id_is_plain = raw
            .ghsa_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-');
        let day = raw
            .published_at
            .as_deref()
            .and_then(|at| at.get(..10))
            .filter(|day| day.parse::<jiff::civil::Date>().is_ok());
        let (Some(day), true, None) = (day, id_is_plain, raw.withdrawn_at) else {
            continue;
        };
        let severity = raw
            .severity
            .as_deref()
            .filter(|s| ["critical", "high", "medium", "low"].contains(s))
            .unwrap_or("unscored");
        found.push(Notice {
            repository: repository.into(),
            id: raw.ghsa_id,
            cve: raw.cve_id.filter(|id| crate::text::is_cve_id(id)),
            severity: severity.to_uppercase(),
            summary: clean(raw.summary.as_deref().unwrap_or(""), 200),
            published: day.into(),
        });
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_repository_names() {
        for good in [
            "composer/composer",
            "WordPress/wordpress-develop",
            "a/b.c_d",
        ] {
            assert!(is_repository(good), "{good}");
        }
        for bad in [
            "composer", "a/b/c", "a/..", "../b", "a/b?x=1", "a/b#", "a/%2e%2e", "a/",
        ] {
            assert!(!is_repository(bad), "{bad}");
        }
    }

    #[test]
    fn withdrawn_and_odd_entries_are_left_out() {
        let body = br#"[
          {"ghsa_id":"GHSA-aaaa-bbbb-cccc","cve_id":null,"severity":"high",
           "summary":"One\u001b[31m","published_at":"2026-11-24T09:19:37Z"},
          {"ghsa_id":"GHSA-gone","severity":"low","published_at":"2026-11-24T00:00:00Z",
           "withdrawn_at":"2026-11-25T00:00:00Z"},
          {"ghsa_id":"x/../y","published_at":"2026-11-24T00:00:00Z"},
          {"ghsa_id":"GHSA-undated","published_at":null}]"#;
        let found = parse("o/r", body).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].severity, "HIGH");
        assert!(!found[0].summary.contains('\u{1b}'));
        assert!(
            found[0]
                .url()
                .ends_with("o/r/security/advisories/GHSA-aaaa-bbbb-cccc")
        );
    }
}
