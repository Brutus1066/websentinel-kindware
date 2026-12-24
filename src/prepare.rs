//! Gets what one check needs and nothing else, so that a first answer takes
//! seconds. `sync` is the one that fetches everything.

use std::collections::HashSet;

use anyhow::Result;

use crate::check::{self, Checked, Checker, Subject};
use crate::collect::{Outcome, Sync};
use crate::config::{Config, project_feed};
use crate::http::Transport;
use crate::status::{SourceState, source_states};
use crate::storage::Storage;

/// Single lookups at NVD, which wants 6 seconds between two.
const NVD_LOOKUPS: usize = 5;

/// The sources without which these subjects cannot be judged.
pub fn essential(config: &Config, subjects: &[&Subject]) -> Vec<&'static str> {
    let products: HashSet<_> = subjects.iter().flat_map(|s| s.products()).collect();
    let feeds = config
        .feeds()
        .into_iter()
        .filter(|(_, enabled, _)| *enabled);
    feeds
        .map(|(name, _, _)| name)
        .filter(|name| {
            matches!(*name, "kev" | "lifecycle")
                || products.iter().any(|p| project_feed(*p) == *name)
        })
        .collect()
}

/// How those sources are doing.
pub fn states(sync: &Sync, store: &Storage, subjects: &[&Subject]) -> Result<Vec<SourceState>> {
    let names = essential(sync.config, subjects);
    let mut states = source_states(sync.config, store, sync.clock.now())?;
    states.retain(|s| names.contains(&s.name.as_str()));
    Ok(states)
}

/// Refreshes the project lists when they are old, then reads the records of
/// the flaws that matter here. What goes wrong is left for the check to
/// tell: it looks at how old its data is.
pub fn prepare(
    sync: &Sync,
    packages: &dyn Transport,
    store: &mut Storage,
    subjects: &[&Subject],
) -> Result<()> {
    let old: HashSet<String> = states(sync, store, subjects)?
        .into_iter()
        .filter(|s| s.outdated)
        .map(|s| s.name)
        .collect();
    let mut failures = 0;
    for name in essential(sync.config, subjects) {
        if !old.contains(name) {
            continue;
        }
        let report = sync.source(store, name)?;
        failures += u32::from(report.outcome != Outcome::Complete);
        // Two in a row: this computer is offline, or behind a wall.
        if failures == 2 {
            return Ok(());
        }
    }

    let results = check_all(sync, packages, store, subjects)?;
    let ids = check::listed(&results);
    let mut read = sync.records(store, &ids)?;
    if read > 0 {
        let results = check_all(sync, packages, store, subjects)?;
        let ids = check::worth_a_lookup(&results);
        read += sync.nvd_records(store, &ids, NVD_LOOKUPS)?;
    }
    if read > 0 || !old.is_empty() {
        sync.likelihoods(store, &ids)?;
    }
    Ok(())
}

fn check_all(
    sync: &Sync,
    packages: &dyn Transport,
    store: &Storage,
    subjects: &[&Subject],
) -> Result<Vec<Checked>> {
    let checker = Checker::new(sync.config, store, packages, sync.clock)?;
    let mut all = Vec::new();
    for subject in subjects {
        // Said again, and to the reader, by the check itself.
        all.extend(checker.each(subject).into_iter().flatten());
    }
    Ok(all)
}
