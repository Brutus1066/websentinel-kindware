//! Typed configuration. Unknown keys are errors, so a typo cannot quietly
//! turn a source or a threshold off.

use crate::sources::github;
use std::path::Path;

use serde::Deserialize;

use crate::check;
use crate::domain::Technology;

/// Written by `websentinel init`. A test keeps it equal to the defaults.
pub const DEFAULT_TOML: &str = include_str!("../config/websentinel.example.toml");

/// The source holding a project's own list of flaws.
pub fn project_feed(technology: Technology) -> &'static str {
    match technology {
        Technology::Php => "php-src",
        Technology::ApacheHttpd => "httpd",
        Technology::Nginx => "nginx.org",
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
    #[error("{path} is not valid:\n{message}")]
    Invalid { path: String, message: String },
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub schema_version: u32,
    #[serde(default)]
    pub policy: Policy,
    #[serde(default)]
    pub watch: Watch,
    #[serde(default)]
    pub sources: Sources,
    #[serde(default)]
    pub sites: Vec<Site>,
    #[serde(default)]
    pub notify: Notify,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Policy {
    pub minimum_cvss: f64,
    pub always_include_kev: bool,
    pub include_unscored: bool,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Watch {
    technologies: Vec<String>,
    pub initial_backfill_days: u32,
    pub every_hours: u32,
    /// Also check the PHP, Apache and nginx installed here.
    pub this_computer: bool,
    /// GitHub projects whose security advisories you want to hear about.
    pub repositories: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Sources {
    pub nvd: Nvd,
    pub kev: Feed,
    /// The lists PHP, Apache and nginx publish themselves.
    pub projects: Feed,
    pub cve: Feed,
    pub epss: Feed,
    pub lifecycle: Feed,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Nvd {
    pub enabled: bool,
    pub stale_after_hours: u32,
    /// Name of the environment variable holding the key, never the key.
    pub api_key_env: String,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Feed {
    pub enabled: bool,
    pub stale_after_hours: u32,
}

/// Where `websentinel watch` sends news, besides the screen.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Notify {
    pub desktop: bool,
    /// Name of the environment variable holding the address, never the
    /// address, which usually contains a secret.
    pub webhook_env: String,
    pub format: WebhookFormat,
    pub send_site_names: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WebhookFormat {
    Discord,
    Slack,
    Text,
}

impl Default for Notify {
    fn default() -> Self {
        Self {
            desktop: false,
            webhook_env: String::new(),
            format: WebhookFormat::Text,
            send_site_names: false,
        }
    }
}

/// What one of your sites runs. Used by `websentinel check` only.
#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
#[serde(deny_unknown_fields, default, rename_all = "kebab-case")]
pub struct Site {
    pub name: String,
    pub php: Option<String>,
    pub apache_httpd: Option<String>,
    pub nginx: Option<String>,
    pub os: Option<String>,
    pub distribution: Option<String>,
    pub unused: Vec<String>,
}

impl Site {
    pub fn versions(&self) -> Vec<(Technology, &str)> {
        [
            (Technology::Php, &self.php),
            (Technology::ApacheHttpd, &self.apache_httpd),
            (Technology::Nginx, &self.nginx),
        ]
        .into_iter()
        .filter_map(|(product, version)| Some((product, version.as_deref()?)))
        .collect()
    }

    pub fn set(&mut self, product: Technology, version: String) -> Option<String> {
        let slot = match product {
            Technology::Php => &mut self.php,
            Technology::ApacheHttpd => &mut self.apache_httpd,
            Technology::Nginx => &mut self.nginx,
        };
        slot.replace(version)
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            schema_version: 1,
            policy: Policy::default(),
            watch: Watch::default(),
            sources: Sources::default(),
            sites: Vec::new(),
            notify: Notify::default(),
        }
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            minimum_cvss: 7.0,
            always_include_kev: true,
            include_unscored: true,
        }
    }
}

impl Default for Watch {
    fn default() -> Self {
        Self {
            technologies: Technology::ALL
                .iter()
                .map(|t| t.key().to_string())
                .collect(),
            initial_backfill_days: 30,
            every_hours: 6,
            this_computer: true,
            repositories: Vec::new(),
        }
    }
}

impl Default for Nvd {
    fn default() -> Self {
        Self {
            enabled: true,
            stale_after_hours: 24,
            api_key_env: "WEBSENTINEL_NVD_KEY".into(),
        }
    }
}

impl Default for Feed {
    fn default() -> Self {
        Self {
            enabled: true,
            stale_after_hours: 24,
        }
    }
}

impl Watch {
    /// The chosen technologies, without duplicates.
    pub fn technologies(&self) -> Vec<Technology> {
        let mut found: Vec<_> = self
            .technologies
            .iter()
            .filter_map(|key| Technology::from_key(key))
            .collect();
        found.sort();
        found.dedup();
        found
    }
}

impl Config {
    /// Every source in the order it is synced: name, whether it is on, and
    /// the hours until it counts as stale.
    pub fn feeds(&self) -> Vec<(&'static str, bool, u32)> {
        let s = &self.sources;
        let feed = |name, feed: &Feed| (name, feed.enabled, feed.stale_after_hours);
        let mut all = vec![feed("kev", &s.kev)];
        for technology in self.watch.technologies() {
            all.push(feed(project_feed(technology), &s.projects));
        }
        all.push(("nvd", s.nvd.enabled, s.nvd.stale_after_hours));
        all.push(feed("cve", &s.cve));
        all.push(feed("epss", &s.epss));
        all.push(feed("lifecycle", &s.lifecycle));
        if !self.watch.repositories.is_empty() {
            // Naming a project is what switches this on.
            all.push(("github", true, s.projects.stale_after_hours));
        }
        all
    }

    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let shown = path.display().to_string();
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: shown.clone(),
            source,
        })?;
        Self::parse(&text).map_err(|message| ConfigError::Invalid {
            path: shown,
            message,
        })
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        // Windows editors like to add a byte order mark.
        let text = text.trim_start_matches('\u{feff}');
        let config: Self = toml::from_str(text).map_err(|e| e.to_string())?;
        let problems = config.problems();
        if problems.is_empty() {
            Ok(config)
        } else {
            Err(problems
                .iter()
                .map(|p| format!("  - {p}"))
                .collect::<Vec<_>>()
                .join("\n"))
        }
    }

    fn problems(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if self.schema_version != 1 {
            problems.push(format!(
                "schema_version is {}, but this version of WebSentinel only understands 1",
                self.schema_version
            ));
        }
        if !(0.0..=10.0).contains(&self.policy.minimum_cvss) {
            problems.push("policy.minimum_cvss must be between 0.0 and 10.0".into());
        }
        let supported = Technology::ALL.map(Technology::key).join(", ");
        if self.watch.technologies.is_empty() {
            problems.push(format!(
                "watch.technologies is empty; choose from: {supported}"
            ));
        }
        for key in &self.watch.technologies {
            if Technology::from_key(key).is_none() {
                problems.push(format!(
                    "watch.technologies: {key:?} is not supported; choose from: {supported}"
                ));
            }
        }
        if !(1..=365).contains(&self.watch.initial_backfill_days) {
            problems.push("watch.initial_backfill_days must be between 1 and 365".into());
        }
        for (name, hours) in [
            ("nvd", self.sources.nvd.stale_after_hours),
            ("kev", self.sources.kev.stale_after_hours),
            ("projects", self.sources.projects.stale_after_hours),
            ("cve", self.sources.cve.stale_after_hours),
            ("epss", self.sources.epss.stale_after_hours),
            ("lifecycle", self.sources.lifecycle.stale_after_hours),
        ] {
            if !(1..=720).contains(&hours) {
                problems.push(format!(
                    "sources.{name}.stale_after_hours must be between 1 and 720"
                ));
            }
        }
        let repositories = &self.watch.repositories;
        // GitHub allows 60 requests an hour without signing in.
        if repositories.len() > 10 {
            problems.push("watch.repositories can hold 10 projects".into());
        }
        for name in repositories {
            if !github::is_repository(name) {
                problems.push(format!(
                    "watch.repositories: write {name:?} as owner/name, \
                     such as composer/composer"
                ));
            }
        }
        if !(1..=168).contains(&self.watch.every_hours) {
            problems.push("watch.every_hours must be between 1 and 168".into());
        }
        if !self.notify.webhook_env.is_empty() && !is_env_name(&self.notify.webhook_env) {
            problems.push(
                "notify.webhook_env must be the NAME of an environment variable in capitals, \
                 such as WEBSENTINEL_WEBHOOK, not the address itself"
                    .into(),
            );
        }
        for (index, site) in self.sites.iter().enumerate() {
            let name = match site.name.as_str() {
                "" => format!("sites, number {}", index + 1),
                name => format!("site {name:?}"),
            };
            if site.name.trim().is_empty() {
                problems.push(format!("{name}: needs a name"));
            }
            if let Err(problem) = check::Subject::from_site(site) {
                problems.push(format!("{name}: {problem}"));
            }
            for (product, _) in site.versions() {
                if !self.watch.technologies().contains(&product) {
                    problems.push(format!(
                        "{name}: add {:?} to watch.technologies to check it",
                        product.key()
                    ));
                }
            }
        }
        if !is_env_name(&self.sources.nvd.api_key_env) {
            // Do not repeat the value: it may be a pasted key.
            problems.push(
                "sources.nvd.api_key_env must be the NAME of an environment variable in capitals, \
                 such as WEBSENTINEL_NVD_KEY, not the key itself"
                    .into(),
            );
        }
        problems
    }
}

fn is_env_name(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_uppercase())
        && name
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_file_equals_the_defaults() {
        assert_eq!(Config::parse(DEFAULT_TOML).unwrap(), Config::default());
        assert_eq!(
            Config::parse("\u{feff}schema_version = 1").unwrap(),
            Config::default()
        );
    }

    #[test]
    fn reports_every_problem_at_once() {
        let error = Config::parse(
            "schema_version = 1\n[policy]\nminimum_cvss = 11.0\n[watch]\ntechnologies = [\"three\"]\ninitial_backfill_days = 0\n",
        )
        .unwrap_err();
        assert!(error.contains("minimum_cvss"), "{error}");
        assert!(error.contains("\"three\" is not supported"), "{error}");
        assert!(error.contains("initial_backfill_days"), "{error}");
    }

    #[test]
    fn rejects_typos_and_nan() {
        let error = Config::parse("schema_version = 1\n[policy]\nminimum_cvs = 5.0\n").unwrap_err();
        assert!(error.contains("minimum_cvs"), "{error}");
        assert!(Config::parse("schema_version = 1\n[policy]\nminimum_cvss = nan\n").is_err());
        assert!(Config::parse("schema_version = 2").is_err());
    }

    #[test]
    fn never_echoes_a_pasted_key() {
        let key = "1a2b3c4d-secret";
        let text = format!("schema_version = 1\n[sources.nvd]\napi_key_env = \"{key}\"\n");
        let error = Config::parse(&text).unwrap_err();
        assert!(!error.contains(key), "{error}");
    }
}
