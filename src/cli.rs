//! Command line. Exit codes: 0 success, 1 failure, 2 invalid usage or
//! configuration, 3 incomplete or outdated data, 4 known flaws found or
//! a version that no longer gets fixes.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use jiff::{SignedDuration, Timestamp};
use serde_json::json;

use crate::check::{self, Checker};
use crate::clock::{Clock, SystemClock, stamp};
use crate::collect::{Outcome, Sync};
use crate::config::{Config, ConfigError, DEFAULT_TOML, Site};
use crate::demo;
use crate::domain::Technology;
use crate::http::{HttpsTransport, Transport};
use crate::lockfile;
use crate::notify;
use crate::policy::{self, Verdict};
use crate::report::{self, Entry, Format, Report};
use crate::status::{SourceState, freshness, is_old, source_states};
use crate::storage::{AdvisoryRow, Storage};
use crate::text::clean;
use crate::tui;

#[derive(Parser)]
#[command(
    name = "websentinel",
    version,
    about = "Shows which known flaws affect the PHP, Apache and nginx versions you run.",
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
    /// Find out which known flaws affect the versions you run
    Check(CheckArgs),
    /// Sync and check your sites again and again, and tell you what is new
    Watch {
        /// Do it one time and stop, for cron or Task Scheduler
        #[arg(long)]
        once: bool,
        /// Hours between rounds, instead of watch.every_hours
        #[arg(long, value_name = "HOURS", conflicts_with = "once",
              value_parser = clap::value_parser!(u32).range(1..=168))]
        every: Option<u32>,
    },
    /// Advisories of the GitHub projects in watch.repositories
    Github {
        #[arg(long)]
        json: bool,
    },
    /// Browse everything in a full-screen terminal view
    Dashboard,
    /// Check the libraries in composer.lock or package-lock.json
    ///
    /// Sends their names and versions to OSV.dev, a free public database.
    Packages {
        #[arg(required = true, value_name = "FILE")]
        files: Vec<PathBuf>,
        /// Machine-readable output, for one file
        #[arg(long)]
        json: bool,
    },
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

#[derive(Args)]
struct CheckArgs {
    /// Such as php=8.4.28 nginx=1.30.8. Leave out to check the sites in your
    /// configuration
    #[arg(value_name = "PRODUCT=VERSION", value_parser = product_version)]
    versions: Vec<(Technology, String)>,
    /// For packages from Debian or Ubuntu, such as debian-13. Asks OSV.dev
    /// about the package, without sending your version
    #[arg(long, requires = "versions")]
    distribution: Option<String>,
    /// linux or windows, to leave out flaws of the other
    #[arg(long, requires = "versions")]
    os: Option<String>,
    /// A module or extension you have turned off, such as ext-soap
    #[arg(long, requires = "versions", value_name = "PART")]
    unused: Vec<String>,
    /// Also show flaws below your threshold
    #[arg(long)]
    all: bool,
    /// Machine-readable output
    #[arg(long)]
    json: bool,
}

fn product_version(text: &str) -> Result<(Technology, String), String> {
    let (product, version) = text.split_once('=').ok_or("write it like php=8.4.28")?;
    Ok((technology(product)?, version.to_string()))
}

#[derive(Subcommand)]
enum AdvisoryCommand {
    /// List advisories of the last year that pass your policy, newest first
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
    /// Every advisory of the last year that passes your policy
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
    /// Also show older advisories, withdrawn ones and those your policy hides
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
        Command::Init
        | Command::Sync
        | Command::Watch { .. }
        | Command::Doctor
        | Command::Packages { .. }
            if cli.demo =>
        {
            bail!(
                "--demo only works with `check`, `dashboard`, `github`, `advisory`, \
                 `report` and `sources`"
            )
        }
        Command::Init => init(&paths, &mut out),
        Command::Sync => sync(&paths, &mut out),
        Command::Doctor => doctor(&paths, &mut out),
        Command::Check(args) => {
            let (config, store) = load(cli, &paths)?;
            check_sites(args, &config, &store, cli.demo, &mut out)
        }
        Command::Packages { files, json } => packages(files, *json, &paths, &mut out),
        Command::Github { json } => {
            let (config, store) = load(cli, &paths)?;
            github_list(&config, &store, *json, &mut out)
        }
        Command::Watch { once, every } => watch(&paths, *once, *every, &mut out),
        Command::Dashboard => {
            let (config, store) = load(cli, &paths)?;
            drop(out);
            tui::run(config, store, paths, cli.demo)?;
            Ok(0)
        }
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

#[derive(Clone)]
pub(crate) struct Paths {
    pub config: PathBuf,
    pub database: PathBuf,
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
    pub fn lock(&self) -> Result<File> {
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
    run_sync(&config, paths, &|step| eprintln!("  {step}..."), out)
}

pub(crate) fn run_sync(
    config: &Config,
    paths: &Paths,
    progress: &dyn Fn(&str),
    out: &mut impl Write,
) -> Result<u8> {
    if !config.feeds().iter().any(|(_, enabled, _)| *enabled) {
        bail!("every source is turned off in {}", paths.config.display());
    }
    if !paths.database.exists() {
        bail!("not set up yet; run `websentinel init` first");
    }
    let _lock = paths.lock()?;
    let mut store = Storage::create_or_upgrade(&paths.database)?;
    let key = nvd_key(config);
    let sync = Sync {
        config,
        transport: &HttpsTransport::default(),
        clock: &SystemClock,
        nvd_key: key.as_deref(),
        progress,
    };

    let mut code = 0;
    for report in sync.run(&mut store)? {
        let counts = report.counts;
        writeln!(
            out,
            "{:<10} {} new, {} changed",
            report.name, counts.new, counts.changed
        )?;
        if let Outcome::Incomplete(why) = report.outcome {
            writeln!(out, "           INCOMPLETE: {why}")?;
            code = 3;
        }
    }
    Ok(code)
}

fn github_list(config: &Config, store: &Storage, json: bool, out: &mut impl Write) -> Result<u8> {
    let notices = store.notices(&config.watch.repositories)?;
    if json {
        let list: Vec<_> = notices
            .iter()
            .map(|n| {
                json!({
                    "repository": n.repository, "id": n.id, "cve": n.cve,
                    "severity": n.severity, "published": n.published,
                    "summary": n.summary, "url": n.url(),
                })
            })
            .collect();
        writeln!(
            out,
            "{}",
            json!({ "schema_version": 1, "advisories": list })
        )?;
    } else if config.watch.repositories.is_empty() {
        writeln!(
            out,
            "No projects yet. Add them to watch.repositories in the settings file."
        )?;
    } else if notices.is_empty() {
        writeln!(out, "Nothing downloaded yet. Run `websentinel sync`.")?;
    } else {
        for n in &notices {
            writeln!(
                out,
                "{}  {:<8}  {}  {}\n            {}",
                n.published,
                n.severity,
                n.repository,
                clean(&n.summary, 90),
                n.url()
            )?;
        }
    }
    Ok(0)
}

fn watch(paths: &Paths, once: bool, every: Option<u32>, out: &mut impl Write) -> Result<u8> {
    loop {
        // Read again each round, so that edits take effect without a restart.
        let config = paths.config()?;
        if config.sites.is_empty() && config.watch.repositories.is_empty() {
            bail!(
                "add [[sites]] or watch.repositories to {} first, so there is something to watch",
                paths.config.display()
            );
        }
        let hours = every.unwrap_or(config.watch.every_hours);
        match watch_round(&config, paths, out) {
            Ok(code) if once => return Ok(code),
            Ok(_) => {}
            Err(error) if once => return Err(error),
            // A full disk or a busy database may be gone by the next round.
            Err(error) => eprintln!("error: {error:#}"),
        }
        writeln!(out, "Next round in {hours} h. Press Ctrl+C to stop.\n")?;
        out.flush()?;
        std::thread::sleep(std::time::Duration::from_secs(u64::from(hours) * 3600));
    }
}

fn watch_round(config: &Config, paths: &Paths, out: &mut impl Write) -> Result<u8> {
    let mut log = Vec::new();
    // What is already here is still worth checking when a sync fails.
    let synced = run_sync(config, paths, &|_| {}, &mut log).unwrap_or_else(|error| {
        eprintln!("error: cannot sync: {error:#}");
        3
    });
    let mut store = Storage::open(&paths.database)?;
    let https = HttpsTransport::default();
    writeln!(out, "{}", stamp(SystemClock.now()))?;
    if synced != 0 {
        out.write_all(&log)?;
    }
    let complete = notify::round(
        config,
        &mut store,
        &https,
        &SystemClock,
        &notify::channels(config),
        out,
    )?;
    Ok(if complete && synced == 0 { 0 } else { 3 })
}

fn nvd_key(config: &Config) -> Option<String> {
    let key = std::env::var(&config.sources.nvd.api_key_env).ok()?;
    let key = key.trim();
    (!key.is_empty()).then(|| key.to_string())
}

pub(crate) fn now(demo: bool) -> Timestamp {
    if demo {
        demo::DemoClock.now()
    } else {
        SystemClock.now()
    }
}

fn check_sites(
    args: &CheckArgs,
    config: &Config,
    store: &Storage,
    demo: bool,
    out: &mut impl Write,
) -> Result<u8> {
    let sites = if !args.versions.is_empty() {
        let mut site = Site {
            os: args.os.clone(),
            distribution: args.distribution.clone(),
            unused: args.unused.clone(),
            ..Site::default()
        };
        for (product, version) in &args.versions {
            if !config.watch.technologies().contains(product) {
                bail!("{} is not in watch.technologies", product.key());
            }
            if site.set(*product, version.clone()).is_some() {
                bail!("{} is given twice", product.key());
            }
        }
        vec![site]
    } else if demo {
        vec![demo::site()]
    } else {
        config.sites.clone()
    };
    if sites.is_empty() {
        bail!(
            "nothing to check; try `websentinel check php=8.4.28`, or add your sites to the configuration"
        );
    }

    let https = HttpsTransport::default();
    let (transport, clock): (&dyn Transport, &dyn Clock) = if demo {
        (&demo::DemoTransport, &demo::DemoClock)
    } else {
        (&https, &SystemClock)
    };
    let checker = Checker::new(config, store, transport, clock)?;
    let mut results = Vec::new();
    for site in &sites {
        let checked = checker.site(site).with_context(|| match &*site.name {
            "" => "cannot check this".to_string(),
            name => format!("cannot check {}", clean(name, 80)),
        })?;
        results.push((site, checked));
    }

    let sources = source_states(config, store, clock.now())?;
    if args.json {
        let document = json!({
            "schema_version": 1,
            "synthetic": demo,
            "generated_at": stamp(clock.now()),
            "sources": sources.iter().map(SourceState::json).collect::<Vec<_>>(),
            "sites": results.iter().map(|(s, r)| check::to_json(s, r)).collect::<Vec<_>>(),
        });
        writeln!(out, "{document:#}")?;
    } else {
        if demo {
            writeln!(out, "DEMO: every flaw below is made up.\n")?;
        }
        for (site, checked) in &results {
            check::print(site, checked, args.all, out)?;
        }
        freshness(&sources, out)?;
    }
    let mut checked = results.iter().flat_map(|(_, checked)| checked);
    if checked.any(|c| !c.supported || c.affected.iter().any(|f| f.included)) {
        Ok(4)
    } else if sources.iter().any(SourceState::is_bad) {
        Ok(3)
    } else {
        Ok(0)
    }
}

fn packages(files: &[PathBuf], json: bool, paths: &Paths, out: &mut impl Write) -> Result<u8> {
    if json && files.len() > 1 {
        bail!("--json works with one file at a time");
    }
    // Works without `init`; the database only adds what CISA says.
    let store = Storage::open(&paths.database).ok();
    let https = HttpsTransport::default();
    let mut found = false;
    for file in files {
        let contents = lockfile::read(file)?;
        if files.len() > 1 {
            writeln!(out, "== {} ==\n", file.display())?;
        }
        found |= lockfile::check(&contents, &https, &SystemClock, store.as_ref(), json, out)?;
    }
    Ok(if found { 4 } else { 0 })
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
    let now = now(demo);
    let (mut hidden, mut older) = (0, 0);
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
        if is_old(&row, now) && !args.all {
            older += 1;
        } else if verdict.included || args.all {
            shown.push((row, verdict));
        } else {
            hidden += 1;
        }
    }

    let sources = source_states(&config, store, now)?;
    if args.json {
        let advisories: Vec<_> = shown.iter().map(advisory_json).collect();
        let document = json!({
            "schema_version": 1,
            "synthetic": demo,
            "generated_at": stamp(now),
            "sources": sources.iter().map(SourceState::json).collect::<Vec<_>>(),
            "hidden_by_policy": hidden,
            "hidden_by_age": older,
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
        "\n{} shown, {hidden} hidden by your policy, {older} older than a year",
        shown.len()
    )?;
    freshness(&sources, out)?;
    Ok(0)
}

pub(crate) fn show(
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
    if let Some(chance) = row.likelihood {
        let percent = chance * 100.0;
        writeln!(
            out,
            "EPSS        {percent:.1}% chance of exploitation in 30 days"
        )?;
    }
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
        // NVD and cve.org both pass on the issuer's score.
        let mut lines: Vec<(String, Vec<&str>)> = Vec::new();
        for s in &row.scores {
            let text = format!("{:.1}  CVSS {}", s.score, s.scheme);
            let issuer = policy::issuer_name(s);
            match lines.iter_mut().find(|(t, _)| *t == text) {
                Some((_, issuers)) if issuers.contains(&issuer) => {}
                Some((_, issuers)) => issuers.push(issuer),
                None => lines.push((text, vec![issuer])),
            }
        }
        for (text, issuers) in lines {
            writeln!(out, "  {text}  by {}", issuers.join(", "))?;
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
    writeln!(out)?;
    freshness(&source_states(config, store, now(demo))?, out)?;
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
    let (title, hours, output) = match command {
        ReportCommand::Daily { hours, output } => (
            format!("WebSentinel: changes in the last {hours} hours"),
            Some(*hours),
            output,
        ),
        ReportCommand::Export { output } => {
            ("WebSentinel: current advisories".into(), None, output)
        }
    };
    let report = build_report(title, hours, config, store, demo)?;
    let text = report::render(&report, output.format);
    match &output.output {
        Some(path) => {
            save(path, &text, output.force)?;
            writeln!(out, "Wrote {}", path.display())?;
        }
        None => out.write_all(text.as_bytes())?,
    }
    Ok(0)
}

pub(crate) fn build_report(
    title: String,
    hours: Option<u32>,
    config: &Config,
    store: &Storage,
    demo: bool,
) -> Result<Report> {
    let now = now(demo);
    let since = hours.map(|h| now - SignedDuration::from_hours(h.into()));
    let changed = since
        .map(|t| store.changed_since(t, config.watch.initial_backfill_days))
        .transpose()?;
    let watched = config.watch.technologies();
    let mut entries = Vec::new();
    for row in store.advisories()? {
        let matches = watched
            .iter()
            .any(|t| row.technologies.iter().any(|key| key == t.key()));
        let wanted = match &changed {
            Some(ids) => ids.contains(&row.id),
            None => !is_old(&row, now),
        };
        if !matches || !wanted {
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
    Ok(Report {
        title,
        generated_at: stamp(now),
        synthetic: demo,
        sources: source_states(config, store, now)?
            .iter()
            .map(SourceState::line)
            .collect(),
        entries,
    })
}

/// Writes a whole file or nothing, and replaces one only when told to.
pub(crate) fn save(path: &Path, text: &str, force: bool) -> Result<()> {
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
        "epss": row.likelihood,
        "published": row.published,
        "updated": row.updated,
    })
}

fn status(
    json: bool,
    config: &Config,
    store: &Storage,
    demo: bool,
    out: &mut impl Write,
) -> Result<u8> {
    let now = now(demo);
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
    let states = source_states(&config, &store, now(false))?;
    for source in &states {
        writeln!(out, "{}", source.line())?;
    }
    if states.iter().any(SourceState::is_bad) {
        writeln!(
            out,
            "\nRun `websentinel sync` to update the sources marked WARNING."
        )?;
        return Ok(1);
    }
    Ok(0)
}
