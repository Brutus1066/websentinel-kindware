//! Which advisories deserve attention. Pure: same input, same answer.

use serde::Serialize;

use crate::config::Policy;
use crate::domain::Score;

const NVD: &str = "nvd@nist.gov";
/// CISA's enrichment programme, as identified in CVE and NVD records.
pub(crate) const CISA_ADP: &str = "134c704f-9b21-4f2e-91b3-4a467353bcc0";

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Verdict {
    /// Passes the configured policy, so is shown by default.
    pub included: bool,
    pub severity: Severity,
    /// The preferred issuer's score. `None` means unknown, never safe.
    pub score: Option<f64>,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Withdrawn,
    Unscored,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Withdrawn => "WITHDRAWN",
            Self::Unscored => "UNSCORED",
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        }
    }

    fn of(score: f64) -> Self {
        match score {
            s if s >= 9.0 => Self::Critical,
            s if s >= 7.0 => Self::High,
            s if s >= 4.0 => Self::Medium,
            _ => Self::Low,
        }
    }
}

pub fn evaluate(
    scores: &[Score],
    known_exploited: bool,
    rejected: bool,
    policy: &Policy,
) -> Verdict {
    if rejected {
        return Verdict {
            included: false,
            severity: Severity::Withdrawn,
            score: None,
            reasons: vec!["withdrawn by its issuer".into()],
        };
    }

    let best = preferred(scores);
    let mut included = false;
    let mut reasons = Vec::new();

    if known_exploited {
        included |= policy.always_include_kev;
        reasons.push("exploitation confirmed by CISA".into());
    }
    match best {
        Some(best) if best.score >= policy.minimum_cvss => {
            included = true;
            reasons.push(format!(
                "CVSS {:.1} meets the {:.1} threshold",
                best.score, policy.minimum_cvss
            ));
        }
        Some(best) => {
            reasons.push(format!(
                "CVSS {:.1} is below the {:.1} threshold",
                best.score, policy.minimum_cvss
            ));
            // When issuers disagree, showing too much beats hiding a real risk.
            if let Some(other) = modern(scores)
                .filter(|s| s.score >= policy.minimum_cvss)
                .max_by(|a, b| a.score.total_cmp(&b.score))
            {
                included = true;
                reasons.push(format!(
                    "but {} scores it {:.1}",
                    issuer_name(other),
                    other.score
                ));
            }
        }
        None => {
            included |= policy.include_unscored;
            reasons.push("not scored yet".into());
        }
    }

    Verdict {
        included,
        severity: best.map_or(Severity::Unscored, |s| Severity::of(s.score)),
        score: best.map(|s| s.score),
        reasons,
    }
}

/// Vendor first, then NVD, then CISA. Within one issuer the higher of its
/// CVSS 3 and 4 scores. CVSS 2 only when there is nothing newer.
fn preferred(scores: &[Score]) -> Option<&Score> {
    let rank = |s: &Score| match s.issuer.as_str() {
        NVD => 1,
        CISA_ADP => 0,
        _ => 2,
    };
    let order = |a: &&Score, b: &&Score| rank(a).cmp(&rank(b)).then(a.score.total_cmp(&b.score));
    modern(scores)
        .max_by(order)
        .or_else(|| scores.iter().max_by(order))
}

fn modern(scores: &[Score]) -> impl Iterator<Item = &Score> {
    scores.iter().filter(|s| !s.scheme.starts_with('2'))
}

pub fn issuer_name(score: &Score) -> &str {
    match score.issuer.as_str() {
        NVD => "NVD",
        CISA_ADP => "CISA",
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn score(issuer: &str, scheme: &str, score: f64) -> Score {
        Score {
            issuer: issuer.into(),
            scheme: scheme.into(),
            vector: String::new(),
            score,
        }
    }

    fn check(scores: &[Score], kev: bool) -> Verdict {
        evaluate(scores, kev, false, &Policy::default())
    }

    #[test]
    fn threshold_is_inclusive() {
        assert!(!check(&[score("v", "3.1", 6.9)], false).included);
        assert!(check(&[score("v", "3.1", 7.0)], false).included);
        assert_eq!(
            check(&[score("v", "3.1", 7.0)], false).severity,
            Severity::High
        );
        assert_eq!(
            check(&[score("v", "3.1", 9.0)], false).severity,
            Severity::Critical
        );
    }

    #[test]
    fn known_exploited_ignores_the_threshold() {
        assert!(check(&[score("v", "3.1", 2.0)], true).included);
    }

    #[test]
    fn unscored_is_included_but_never_given_a_score() {
        let verdict = check(&[], false);
        assert!(verdict.included);
        assert_eq!(verdict.score, None);
        assert_eq!(verdict.severity, Severity::Unscored);

        let strict = Policy {
            include_unscored: false,
            ..Policy::default()
        };
        assert!(!evaluate(&[], false, false, &strict).included);
        assert!(evaluate(&[], true, false, &strict).included);
    }

    #[test]
    fn vendor_score_is_shown_but_disagreement_is_not_hidden() {
        let verdict = check(
            &[score(NVD, "3.1", 9.8), score("vendor", "3.1", 5.0)],
            false,
        );
        assert_eq!(verdict.score, Some(5.0));
        assert!(verdict.included);
        assert!(
            verdict
                .reasons
                .iter()
                .any(|r| r.contains("NVD scores it 9.8"))
        );
    }

    #[test]
    fn cvss2_is_a_last_resort() {
        let verdict = check(
            &[score("vendor", "2.0", 10.0), score(NVD, "3.1", 4.0)],
            false,
        );
        assert_eq!(verdict.score, Some(4.0));
        assert!(!verdict.included);
        assert_eq!(check(&[score(NVD, "2.0", 7.5)], false).score, Some(7.5));
    }

    #[test]
    fn withdrawn_is_never_included() {
        let verdict = evaluate(&[score("v", "3.1", 9.9)], true, true, &Policy::default());
        assert!(!verdict.included);
        assert_eq!(verdict.severity, Severity::Withdrawn);
    }
}
