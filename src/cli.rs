//! Command line. Exit codes: 0 success, 1 failure, 2 invalid usage or
//! configuration, 3 incomplete sync (what was received is kept).

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, TimeDelta, Utc};
use clap::{Args, Parser, Subcommand};
use serde_json::json;

use crate::clock::{SystemClock, stamp};
use crate::collect::{Outcome, Sync};
use crate::config::{Config, ConfigError, DEFAULT_TOML};
use crate::demo;
use crate::domain::Technology;
use crate::http::HttpsTransport;
use crate::policy::{self, Verdict};
use crate::report::{self, Entry, Format, Report};
use crate::storage::{AdvisoryRow, Storage};
use crate::text::clean;

#[derive(Parser)]
#[command(
    name = "websentinel",
    version,
    about = "Watches public security advisories for the software your websites run on.",
    after_help = "WebSentinel by LAZYFROG | kindware.dev"
)]
struct Cli {
    /// Keep the configuration and database in this folder
    #[arg(long, global = true, value_name = "FOLDER")]
    data_dir: Option<PathBuf>,
    /// Show made-up example data instead of your own
    #[arg(long, global = true)]
    demo: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create the configuration and database, or upgrade the database
    Init,
    /// Download new and changed advisories
    Sync,
    /// Look at stored advisories
    #[command(subcommand)]
    Advisory(AdvisoryCommand),
    /// Write a report as Markdown, BBCode, HTML, CSV or JSON
    #[command(subcommand)]
    Report(ReportCommand),
    /// Look at where the data comes from
    #[command(subcommand)]
    Sources(SourcesCommand),
    /// Check the installation, without using the network
    Doctor,
}

#[derive(Subcommand)]
enum AdvisoryCommand {
    /// List advisories that pass your policy, newest first
    List(ListArgs),
    /// Show everything stored about one advisory
    Show {
        /// For example CVE-2024-4577
        id: String,
        /// Machine-readable output
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum ReportCommand {
    /// Advisories that are new or changed recently
    Daily {
        /// How far back to look
        #[arg(long, default_value_t = 24, value_parser = clap::value_parser!(u32).range(1..=8760))]
        hours: u32,
        #[command(flatten)]
        output: OutputArgs,
    },
    /// Every advisory that passes your policy
    Export {
        #[command(flatten)]
        output: OutputArgs,
    },
}

#[derive(Args)]
struct OutputArgs {
    #[arg(long, value_enum, default_value = "markdown")]
    format: Format,
    /// Write to this file instead of the screen
    #[arg(long, value_name = "FILE")]
    output: Option<PathBuf>,
    /// Replace the file if it already exists
    #[arg(long, requires = "output")]
    force: bool,
}

#[derive(Subcommand)]
enum SourcesCommand {
    /// Show when each source last worked
    Status {
        /// Machine-readable output
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args)]
struct ListArgs {
    /// Only this technology: php, apache-httpd or nginx
    #[arg(long, value_parser = technology)]
    tech: Option<Technology>,
    /// Use this CVSS threshold instead of the configured one
    #[arg(long, value_parser = cvss)]
    min_score: Option<f64>,
    /// Only advisories CISA confirms are being exploited
    #[arg(long)]
    kev: bool,
    /// Also show advisories your policy hides, and withdrawn ones
    #[arg(long)]
    all: bool,
    /// Machine-readable output
    #[arg(long)]
    json: bool,
}

fn technology(text: &str) -> Result<Technology, String> {
    Technology::from_key(text).ok_or_else(|| {
        let supported = Technology::ALL.map(Technology::key).join(", ");
        format!("choose from: {supported}")
    })
}

fn cvss(text: &str) -> Result<f64, String> {
    text.parse()
        .ok()
        .filter(|score| (0.0..=10.0).contains(score))
        .ok_or_else(|| "must be between 0.0 and 10.0".into())
}

pub fn run() -> ExitCode {
    let cli = Cli::parse();
    match execute(&cli) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            // `websentinel ... | head` closing early is not a failure.
            if let Some(io) = error.downcast_ref::<std::io::Error>()
                && io.kind() == ErrorKind::BrokenPipe
            {
                return ExitCode::SUCCESS;
            }
            eprintln!("error: {error:#}");
            ExitCode::from(if error.is::<ConfigError>() { 2 } else { 1 })
        }
    }
}

fn execute(cli: &Cli) -> Result<u8> {
    let paths = Paths::find(cli.data_dir.as_deref())?;
    let mut out = std::io::stdout().lock();
    match &cli.command {
        Command::Init | Command::Sync | Command::Doctor if cli.demo => {
            bail!("--demo only works with `advisory`, `report` and `sources`")
        }
        Command::Init => init(&paths, &mut out),
        Command::Sync => sync(&paths, &mut out),
        Command::Doctor => doctor(&paths, &mut out),
        Command::Advisory(AdvisoryCommand::List(args)) => {
            let (config, store) = load(cli, &paths)?;
            list(args, config, &store, cli.demo, &mut out)
        }
        Command::Advisory(AdvisoryCommand::Show { id, json }) => {
            let (config, store) = load(cli, &paths)?;
            show(id, *json, &config, &store, cli.demo, &mut out)
        }
        Command::Report(command) => {
            let (config, store) = load(cli, &paths)?;
            write_report(command, &config, &store, cli.demo, &mut out)
        }
        Command::Sources(SourcesCommand::Status { json }) => {
            let (config, store) = load(cli, &paths)?;
            status(*json, &config, &store, cli.demo, &mut out)
        }
    }
}

fn load(cli: &Cli, paths: &Paths) -> Result<(Config, Storage)> {
    if cli.demo {
        return Ok((Config::default(), demo::storage()?));
    }
    Ok((paths.config()?, Storage::open(&paths.database)?))
}

struct Paths {
    config: PathBuf,
    database: PathBuf,
    lock: PathBuf,
}

impl Paths {
    fn find(data_dir: Option<&Path>) -> Result<Self> {
        let (config, data) = match data_dir {
            Some(dir) => (dir.to_path_buf(), dir.to_path_buf()),
            None => {
                let dirs = directories::ProjectDirs::from("dev", "kindware", "websentinel")
                    .context("cannot find your user folder; use --data-dir")?;
                (dirs.config_dir().into(), dirs.data_local_dir().into())
            }
        };
        Ok(Self {
            config: config.join("websentinel.toml"),
            database: data.join("websentinel.db"),
            lock: data.join("websentinel.lock"),
        })
    }

    fn config(&self) -> Result<Config> {
        if !self.config.exists() {
            bail!("not set up yet; run `websentinel init` first");
        }
        Ok(Config::load(&self.config)?)
    }

    /// Held for as long as the returned file is open.
    fn lock(&self) -> Result<File> {
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&self.lock)
            .with_context(|| format!("cannot open {}", self.lock.display()))?;
        match file.try_lock() {
            Ok(()) => Ok(file),
            Err(TryLockError::WouldBlock) => bail!("another WebSentinel is already syncing"),
            Err(TryLockError::Error(error)) => Err(error).context("cannot lock the data folder"),
        }
    }
}

fn init(paths: &Paths, out: &mut impl Write) -> Result<u8> {
    for path in [&paths.config, &paths.database] {
        let folder = path.parent().context("invalid data folder")?;
        std::fs::create_dir_all(folder)
            .with_context(|| format!("cannot create {}", folder.display()))?;
    }
    let mut new_file = OpenOptions::new();
    match new_file.write(true).create_new(true).open(&paths.config) {
        Ok(mut file) => {
            file.write_all(DEFAULT_TOML.as_bytes())?;
            writeln!(out, "Created   {}", paths.config.display())?;
        }
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            writeln!(out, "Kept      {}", paths.config.display())?;
        }
        Err(error) => {
            return Err(error).with_context(|| format!("cannot create {}", paths.config.display()));
        }
    }
    paths.config()?;
    let _lock = paths.lock()?;
    Storage::create_or_upgrade(&paths.database)?;
    writeln!(out, "Database  {}", paths.database.display())?;
    writeln!(out, "\nReady. Next: websentinel sync")?;
    Ok(0)
}

fn sync(paths: &Paths, out: &mut impl Write) -> Result<u8> {
    let config = paths.config()?;
    if !config.sources.nvd.enabled && !config.sources.kev.enabled {
        bail!("every source is turned off in {}", paths.config.display());
    }
    if !paths.database.exists() {
        bail!("not set up yet; run `websentinel init` first");
    }
    let _lock = paths.lock()?;
    let mut store = Storage::create_or_upgrade(&paths.database)?;
    let key = nvd_key(&config);
    let sync = Sync {
        config: &config,
        transport: &HttpsTransport::default(),
        clock: &SystemClock,
        nvd_key: key.as_deref(),
        progress: &|step| eprintln!("  {step}..."),
    };

    let mut code = 0;
    for report in sync.run(&mut store)? {
        let counts = report.counts;
        writeln!(
            out,
            "{:<4} {} new, {} changed, {} unrelated ignored",
            report.name, counts.new, counts.changed, counts.unrelated
        )?;
        if let Outcome::Incomplete(why) = report.outcome {
            writeln!(out, "     INCOMPLETE: {why}")?;
            code = 3;
        }
    }
    Ok(code)
}

fn nvd_key(config: &Config) -> Option<String> {
    let key = std::env::var(&config.sources.nvd.api_key_env).ok()?;
    let key = key.trim();
    (!key.is_empty()).then(|| key.to_string())
}

fn list(
    args: &ListArgs,
    mut config: Config,
    store: &Storage,
    demo: bool,
    out: &mut impl Write,
) -> Result<u8> {
    if let Some(score) = args.min_score {
        config.policy.minimum_cvss = score;
    }
    let wanted = match args.tech {
        Some(technology) => vec![technology],
        None => config.watch.technologies(),
    };
    let mut hidden = 0;
    let mut shown: Vec<(AdvisoryRow, Verdict)> = Vec::new();
    for row in store.advisories()? {
        let exploited = row.kev_added.is_some();
        let matches = wanted
            .iter()
            .any(|t| row.technologies.iter().any(|key| key == t.key()));
        if !matches || (args.kev && !exploited) {
            continue;
        }
        let verdict = policy::evaluate(&row.scores, exploited, row.rejected, &config.policy);
        if verdict.included || args.all {
            shown.push((row, verdict));
        } else {
            hidden += 1;
        }
    }

    let now = Utc::now();
    let sources = source_states(&config, store, now)?;
    if args.json {
        let advisories: Vec<_> = shown.iter().map(advisory_json).collect();
        let document = json!({
            "schema_version": 1,
            "synthetic": demo,
            "generated_at": stamp(now),
            "sources": sources.iter().map(SourceState::json).collect::<Vec<_>>(),
            "hidden_by_policy": hidden,
            "advisories": advisories,
        });
        writeln!(out, "{}", serde_json::to_string_pretty(&document)?)?;
        return Ok(0);
    }

    if demo {
        writeln!(out, "DEMO: every advisory below is made up.\n")?;
    }
    if shown.is_empty() {
        writeln!(
            out,
            "Nothing stored matches. That does not prove you are safe."
        )?;
    } else {
        writeln!(
            out,
            "{:<16} {:<9} {:>5}  {:<9} {:<12} {:<10} TITLE",
            "ID", "SEVERITY", "SCORE", "EXPLOITED", "TECHNOLOGY", "PUBLISHED"
        )?;
    }
    for (row, verdict) in &shown {
        let published = row.published.as_deref().and_then(|p| p.get(..10));
        writeln!(
            out,
            "{:<16} {:<9} {:>5}  {:<9} {:<12} {:<10} {}",
            row.id,
            verdict.severity.label(),
            verdict.score.map_or("?".into(), |s| format!("{s:.1}")),
            if row.kev_added.is_some() { "YES" } else { "-" },
            row.technologies.join(","),
            published.unwrap_or("?"),
            clean(&row.title, 70),
        )?;
    }
    writeln!(
        out,
        "\n{} shown, {hidden} hidden by your policy",
        shown.len()
    )?;
    for source in &sources {
        writeln!(out, "{}", source.line())?;
    }
    Ok(0)
}

fn show(
    id: &str,
    as_json: bool,
    config: &Config,
    store: &Storage,
    demo: bool,
    out: &mut impl Write,
) -> Result<u8> {
    let id = id.trim().to_ascii_uppercase();
    let row = store.advisories()?.into_iter().find(|r| r.id == id);
    let (Some(row), Some(details)) = (row, store.details(&id)?) else {
        bail!(
            "{} is not stored here. That does not prove it does not affect you.",
            clean(&id, 40)
        );
    };
    let verdict = policy::evaluate(
        &row.scores,
        row.kev_added.is_some(),
        row.rejected,
        &config.policy,
    );
    if as_json {
        let mut document = advisory_json(&(row, verdict));
        document["schema_version"] = json!(1);
        document["synthetic"] = json!(demo);
        document["summary"] = json!(details.summary);
        document["upstream_status"] = json!(details.upstream_status);
        document["affected"] = json!(details.affected);
        document["known_exploited"] = json!(details.exploited);
        document["references"] = details
            .references
            .iter()
            .map(|(url, kind)| json!({ "url": url, "kind": kind }))
            .collect();
        document["history"] = details
            .history
            .iter()
            .map(|(kind, at)| json!({ "kind": kind, "at": at }))
            .collect();
        writeln!(out, "{document:#}")?;
        return Ok(0);
    }

    if demo {
        writeln!(out, "DEMO: this advisory is made up.\n")?;
    }
    writeln!(out, "{}  {}", row.id, row.title)?;
    writeln!(
        out,
        "Severity    {} {}",
        verdict.severity.label(),
        verdict.score.map_or(String::new(), |s| format!("{s:.1}"))
    )?;
    writeln!(out, "Why         {}", verdict.reasons.join("; "))?;
    writeln!(out, "Technology  {}", row.technologies.join(", "))?;
    writeln!(
        out,
        "Published   {}",
        row.published.as_deref().unwrap_or("unknown")
    )?;
    writeln!(out, "First seen  {}", details.first_seen)?;
    if let Some(status) = &details.upstream_status {
        writeln!(out, "NVD status  {status}")?;
    }
    if let Some(kev) = &details.exploited {
        writeln!(
            out,
            "\nEXPLOITED, according to CISA since {}",
            kev.date_added
        )?;
        writeln!(out, "  Action: {}", wrap(&kev.required_action, 10))?;
        writeln!(out, "  Ransomware use: {}", kev.ransomware)?;
    }
    writeln!(out, "\n{}", wrap(&details.summary, 0))?;

    writeln!(out, "\nAffected versions, as stated by the sources:")?;
    let affected = report::describe_all(&details.affected);
    if affected.is_empty() {
        writeln!(out, "  not stated yet")?;
    }
    for line in affected {
        writeln!(out, "  {line}")?;
    }
    if !row.scores.is_empty() {
        writeln!(out, "\nScores:")?;
        for s in &row.scores {
            writeln!(out, "  {:.1}  CVSS {}  by {}", s.score, s.scheme, s.issuer)?;
        }
    }
    if !details.references.is_empty() {
        writeln!(out, "\nFixes and vendor notices:")?;
        for (url, kind) in &details.references {
            writeln!(out, "  {kind:<10} {url}")?;
        }
    }
    writeln!(out, "\nHistory:")?;
    for (kind, at) in &details.history {
        writeln!(out, "  {at}  {}", kind.replace('_', " "))?;
    }
    for source in source_states(config, store, Utc::now())? {
        writeln!(out, "{}", source.line())?;
    }
    Ok(0)
}

/// Breaks long text into lines, indenting all but the first.
fn wrap(text: &str, indent: usize) -> String {
    let mut out = String::new();
    let mut column = indent;
    for word in text.split_whitespace() {
        let length = word.chars().count();
        if column > indent && column + 1 + length > 90 {
            out.push('\n');
            out.push_str(&" ".repeat(indent));
            column = indent;
        } else if column > indent {
            out.push(' ');
            column += 1;
        }
        out.push_str(word);
        column += length;
    }
    out
}

fn write_report(
    command: &ReportCommand,
    config: &Config,
    store: &Storage,
    demo: bool,
    out: &mut impl Write,
) -> Result<u8> {
    let now = Utc::now();
    let (title, since, output) = match command {
        ReportCommand::Daily { hours, output } => (
            format!("WebSentinel: changes in the last {hours} hours"),
            Some(now - TimeDelta::hours((*hours).into())),
            output,
        ),
        ReportCommand::Export { output } => {
            ("WebSentinel: current advisories".into(), None, output)
        }
    };
    let changed = since.map(|t| store.changed_since(t)).transpose()?;
    let watched = config.watch.technologies();
    let mut entries = Vec::new();
    for row in store.advisories()? {
        let matches = watched
            .iter()
            .any(|t| row.technologies.iter().any(|key| key == t.key()));
        if !matches || changed.as_ref().is_some_and(|ids| !ids.contains(&row.id)) {
            continue;
        }
        let verdict = policy::evaluate(
            &row.scores,
            row.kev_added.is_some(),
            row.rejected,
            &config.policy,
        );
        // A withdrawal is news in a daily report, even though it is hidden elsewhere.
        if !verdict.included && !(row.rejected && changed.is_some()) {
            continue;
        }
        let Some(details) = store.details(&row.id)? else {
            continue;
        };
        entries.push(Entry {
            severity: verdict.severity.label().into(),
            score: verdict.score,
            reasons: verdict.reasons,
            affected: report::describe_all(&details.affected),
            links: details.references,
            id: row.id,
            title: row.title,
            exploited_since: row.kev_added,
            technologies: row.technologies,
            published: row.published,
        });
    }
    // Most urgent first.
    entries.sort_by(|a, b| {
        b.exploited_since
            .is_some()
            .cmp(&a.exploited_since.is_some())
            .then(b.score.unwrap_or(10.1).total_cmp(&a.score.unwrap_or(10.1)))
            .then(b.published.cmp(&a.published))
    });
    let text = report::render(
        &Report {
            title,
            generated_at: stamp(now),
            synthetic: demo,
            sources: source_states(config, store, now)?
                .iter()
                .map(SourceState::line)
                .collect(),
            entries,
        },
        output.format,
    );
    match &output.output {
        Some(path) => {
            save(path, &text, output.force)?;
            writeln!(out, "Wrote {}", path.display())?;
        }
        None => out.write_all(text.as_bytes())?,
    }
    Ok(0)
}

/// Writes a whole file or nothing, and replaces one only when told to.
fn save(path: &Path, text: &str, force: bool) -> Result<()> {
    if path.exists() && !force {
        bail!(
            "{} already exists; add --force to replace it",
            path.display()
        );
    }
    let mut name = path
        .file_name()
        .context("that is not a file name")?
        .to_owned();
    name.push(".part");
    let part = path.with_file_name(name);
    std::fs::write(&part, text)
        .and_then(|()| std::fs::rename(&part, path))
        .inspect_err(|_| {
            let _ = std::fs::remove_file(&part);
        })
        .with_context(|| format!("cannot write {}", path.display()))
}

fn advisory_json((row, verdict): &(AdvisoryRow, Verdict)) -> serde_json::Value {
    json!({
        "id": row.id,
        "title": row.title,
        "technologies": row.technologies,
        "severity": verdict.severity,
        "score": verdict.score,
        "scores": row.scores,
        "known_exploited_since": row.kev_added,
        "withdrawn": row.rejected,
        "included": verdict.included,
        "reasons": verdict.reasons,
        "published": row.published,
        "updated": row.updated,
    })
}

struct SourceState {
    name: String,
    health: String,
    last_success: Option<DateTime<Utc>>,
    age: String,
    error: Option<String>,
}

impl SourceState {
    fn line(&self) -> String {
        let mark = match self.health.as_str() {
            "ok" | "off" => "",
            _ => "WARNING ",
        };
        let error = match &self.error {
            Some(error) => format!(" ({})", clean(error, 200)),
            None => String::new(),
        };
        format!(
            "{mark}{}: {}, last complete sync {}{error}",
            self.name, self.health, self.age
        )
    }

    fn json(&self) -> serde_json::Value {
        json!({
            "name": self.name,
            "health": self.health,
            "last_success": self.last_success.map(stamp),
            "error": self.error,
        })
    }
}

fn source_states(config: &Config, store: &Storage, now: DateTime<Utc>) -> Result<Vec<SourceState>> {
    let (nvd, kev) = (&config.sources.nvd, &config.sources.kev);
    let mut states = Vec::new();
    for (name, enabled, stale_after) in [
        ("nvd", nvd.enabled, nvd.stale_after_hours),
        ("kev", kev.enabled, kev.stale_after_hours),
    ] {
        let row = store.source(name)?;
        let health = if enabled {
            row.health_at(now, stale_after)
        } else {
            "off"
        };
        states.push(SourceState {
            health: health.to_string(),
            age: row.last_success.map_or("never".into(), |at| age(now, at)),
            last_success: row.last_success,
            name: row.name,
            error: row.last_error,
        });
    }
    Ok(states)
}

fn age(now: DateTime<Utc>, then: DateTime<Utc>) -> String {
    let minutes = (now - then).num_minutes().max(0);
    match minutes {
        0..=1 => "just now".into(),
        2..=119 => format!("{minutes} minutes ago"),
        120..=2879 => format!("{} hours ago", minutes / 60),
        _ => format!("{} days ago", minutes / 1440),
    }
}

fn status(
    json: bool,
    config: &Config,
    store: &Storage,
    demo: bool,
    out: &mut impl Write,
) -> Result<u8> {
    let now = Utc::now();
    let sources = source_states(config, store, now)?;
    if json {
        let document = json!({
            "schema_version": 1,
            "synthetic": demo,
            "generated_at": stamp(now),
            "sources": sources.iter().map(SourceState::json).collect::<Vec<_>>(),
        });
        writeln!(out, "{}", serde_json::to_string_pretty(&document)?)?;
        return Ok(0);
    }
    if demo {
        writeln!(out, "DEMO: no source was contacted.\n")?;
    }
    for source in &sources {
        writeln!(out, "{}", source.line())?;
    }
    writeln!(
        out,
        "\nThis product uses the NVD API but is not endorsed or certified by the NVD."
    )?;
    Ok(0)
}

fn doctor(paths: &Paths, out: &mut impl Write) -> Result<u8> {
    writeln!(out, "WebSentinel {}", env!("CARGO_PKG_VERSION"))?;
    writeln!(out, "Configuration  {}", paths.config.display())?;
    let config = paths.config()?;
    writeln!(out, "               valid")?;
    writeln!(out, "Database       {}", paths.database.display())?;
    let store = Storage::open(&paths.database)?;
    store.check()?;
    writeln!(out, "               healthy")?;
    let key = match nvd_key(&config) {
        Some(_) => "set",
        None => "not set (optional, makes syncing faster)",
    };
    writeln!(out, "NVD API key    {key}")?;
    let states = source_states(&config, &store, Utc::now())?;
    for source in &states {
        writeln!(out, "{}", source.line())?;
    }
    if states.iter().any(|s| s.health != "ok" && s.health != "off") {
        writeln!(
            out,
            "\nRun `websentinel sync` to update the sources marked WARNING."
        )?;
        return Ok(1);
    }
    Ok(0)
}
