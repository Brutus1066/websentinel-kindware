//! The facts every source is normalised into.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Technology {
    Php,
    ApacheHttpd,
    Nginx,
}

impl Technology {
    pub const ALL: [Technology; 3] = [Self::Php, Self::ApacheHttpd, Self::Nginx];

    pub fn key(self) -> &'static str {
        match self {
            Self::Php => "php",
            Self::ApacheHttpd => "apache-httpd",
            Self::Nginx => "nginx",
        }
    }

    pub fn from_key(key: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.key() == key)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Score {
    /// Who assigned it, exactly as the source names them.
    pub issuer: String,
    /// CVSS version, such as `3.1`.
    pub scheme: String,
    pub vector: String,
    pub score: f64,
}

/// What an affected-version statement is based on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Basis {
    /// Published by the CVE issuer, normally the vendor.
    Vendor,
    /// NVD's own product analysis.
    Cpe,
}

impl Basis {
    pub fn key(self) -> &'static str {
        match self {
            Self::Vendor => "vendor",
            Self::Cpe => "cpe",
        }
    }
}

/// Version facts, kept as the source stated them. Interpreting them is the
/// job of the assessment engine, not the collector.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Affected {
    pub product: Technology,
    pub basis: Basis,
    pub issuer: String,
    pub range: Value,
    /// Anything else that must also be true, such as a platform.
    pub conditions: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    pub url: String,
    pub kind: &'static str,
}

/// One advisory as reported by one source.
#[derive(Debug, Clone, PartialEq)]
pub struct Candidate {
    pub cve: String,
    pub title: String,
    /// Written as a title, not cut from the description.
    pub has_real_title: bool,
    pub summary: String,
    /// `None` when the source does not track withdrawals.
    pub rejected: Option<bool>,
    pub upstream_status: Option<String>,
    pub published: Option<Timestamp>,
    pub updated: Option<Timestamp>,
    pub scores: Vec<Score>,
    pub affected: Vec<Affected>,
    pub references: Vec<Reference>,
}

impl Candidate {
    /// The parts whose change is worth an event. Order-independent, and free
    /// of timestamps and prose.
    pub fn evidence(&self) -> Evidence {
        let mut scores = self.scores.clone();
        scores.sort_by_key(|s| serde_json::to_string(s).unwrap_or_default());
        scores.dedup();
        let mut affected = self.affected.clone();
        affected.sort_by_key(|a| serde_json::to_string(a).unwrap_or_default());
        affected.dedup();
        Evidence {
            rejected: self.rejected == Some(true),
            scores,
            affected,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    pub rejected: bool,
    pub scores: Vec<Score>,
    pub affected: Vec<Affected>,
}

/// One entry of CISA's Known Exploited Vulnerabilities catalogue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KevEntry {
    pub cve: String,
    pub product: Option<Technology>,
    pub name: String,
    pub description: String,
    pub date_added: String,
    pub due_date: Option<String>,
    pub required_action: String,
    pub ransomware: String,
}

/// A release line, such as PHP 8.2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Branch {
    pub name: String,
    pub latest: String,
    pub supported: bool,
    /// The day of its first release, when known.
    pub starts: Option<String>,
    /// The day security fixes end or ended, when known.
    pub ends: Option<String>,
}
