//! `websentinel dashboard`. The state and the drawing take no terminal, so
//! they can be tested; `run` is the only part that touches one.

use std::io::Write;
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use anyhow::Result;
use ratatui::Frame;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Paragraph, Row, Table, TableState, Wrap};

use crate::check::{self, Checked, Checker};
use crate::cli::{self, Paths};
use crate::clock::{Clock, SystemClock};
use crate::config::Config;
use crate::demo;
use crate::domain::{Branch, Technology};
use crate::http::{HttpsTransport, Transport};
use crate::policy::{self, Severity, Verdict};
use crate::report::{self, Format};
use crate::sources::github::Notice;
use crate::status::{SourceState, is_old, source_states};
use crate::storage::{AdvisoryRow, Storage};
use crate::text::clean;

const SCREENS: [&str; 8] = [
    "Overview",
    "Advisories",
    "GitHub",
    "Sites",
    "Releases",
    "Sources",
    "Settings",
    "Reports",
];
const FILTERS: [&str; 5] = ["all", "exploited", "php", "apache-httpd", "nginx"];
const FORMATS: [(Format, &str, &str); 5] = [
    (Format::Markdown, "Markdown", "md"),
    (Format::Bbcode, "BBCode", "txt"),
    (Format::Html, "HTML", "html"),
    (Format::Csv, "CSV", "csv"),
    (Format::Json, "JSON", "json"),
];

const OVERVIEW: usize = 0;
const ADVISORIES: usize = 1;
const GITHUB: usize = 2;
const SITES: usize = 3;
const REPORTS: usize = 7;

type SiteResult = (String, Result<Vec<Checked>, String>);

/// Everything shown, read in one go.
struct Data {
    advisories: Vec<(AdvisoryRow, Verdict)>,
    sites: Vec<SiteResult>,
    branches: Vec<(Technology, Vec<Branch>)>,
    sources: Vec<SourceState>,
    events: Vec<(String, String, String)>,
    notices: Vec<Notice>,
}

impl Data {
    fn load(config: &Config, store: &Storage, demo: bool) -> Result<Self> {
        let now = cli::now(demo);
        let watched = config.watch.technologies();
        let mut advisories = Vec::new();
        for row in store.advisories()? {
            let matches = watched
                .iter()
                .any(|t| row.technologies.iter().any(|k| k == t.key()));
            let exploited = row.kev_added.is_some();
            let verdict = policy::evaluate(&row.scores, exploited, row.rejected, &config.policy);
            if matches && verdict.included && !is_old(&row, now) {
                advisories.push((row, verdict));
            }
        }

        let https = HttpsTransport::default();
        let (transport, clock): (&dyn Transport, &dyn Clock) = if demo {
            (&demo::DemoTransport, &demo::DemoClock)
        } else {
            (&https, &SystemClock)
        };
        let checker = Checker::new(config, store, transport, clock)?;
        let sites = cli::targets(config, demo)
            .into_iter()
            .map(|(name, subject)| {
                let result = subject.and_then(|s| {
                    let checked = checker.subject(&s);
                    checked.map_err(|e| format!("{e:#}"))
                });
                (name, result)
            })
            .collect();

        let mut branches = Vec::new();
        for technology in watched {
            let mut list = store.branches(technology)?;
            list.sort_by_key(|b| std::cmp::Reverse(crate::version::Version::parse(&b.name)));
            branches.push((technology, list));
        }
        Ok(Self {
            advisories,
            sites,
            branches,
            sources: source_states(config, store, now)?,
            events: store.latest_events(12)?,
            notices: store.notices(&config.watch.repositories)?,
        })
    }
}

pub struct App {
    config: Config,
    store: Storage,
    demo: bool,
    config_file: String,
    data: Data,
    screen: usize,
    selected: usize,
    filter: usize,
    search: String,
    searching: bool,
    format: usize,
    /// The chosen report, built once rather than at every redraw.
    preview: String,
    /// A full page of text on top of the current screen, and how far down.
    page: Option<(String, u16)>,
    status: String,
    pub quit: bool,
    wants_refresh: bool,
}

impl App {
    pub(crate) fn new(
        config: Config,
        store: Storage,
        demo: bool,
        config_file: String,
    ) -> Result<Self> {
        let data = Data::load(&config, &store, demo)?;
        Ok(Self {
            config,
            store,
            demo,
            config_file,
            data,
            screen: OVERVIEW,
            selected: 0,
            filter: 0,
            search: String::new(),
            searching: false,
            format: 0,
            preview: String::new(),
            page: None,
            status: String::new(),
            quit: false,
            wants_refresh: false,
        })
    }

    fn reload(&mut self) -> Result<()> {
        self.data = Data::load(&self.config, &self.store, self.demo)?;
        if self.screen == REPORTS {
            self.build_preview();
        }
        self.selected = self.selected.min(self.rows().saturating_sub(1));
        Ok(())
    }

    fn visible(&self) -> Vec<&(AdvisoryRow, Verdict)> {
        let wanted = self.search.to_lowercase();
        let keep = |(row, _): &&(AdvisoryRow, Verdict)| {
            let in_filter = match FILTERS[self.filter] {
                "all" => true,
                "exploited" => row.kev_added.is_some(),
                tech => row.technologies.iter().any(|t| t == tech),
            };
            in_filter
                && (row.id.to_lowercase().contains(&wanted)
                    || row.title.to_lowercase().contains(&wanted))
        };
        self.data.advisories.iter().filter(keep).collect()
    }

    /// (site, product) pairs, or a site that could not be checked.
    fn site_rows(&self) -> Vec<(&str, Result<&Checked, &str>)> {
        let mut rows = Vec::new();
        for (site, result) in &self.data.sites {
            match result {
                Ok(list) => rows.extend(list.iter().map(|c| (site.as_str(), Ok(c)))),
                Err(error) => rows.push((site.as_str(), Err(error.as_str()))),
            }
        }
        rows
    }

    fn rows(&self) -> usize {
        match self.screen {
            ADVISORIES => self.visible().len(),
            GITHUB => self.data.notices.len(),
            SITES => self.site_rows().len(),
            REPORTS => FORMATS.len(),
            _ => 0,
        }
    }

    fn go(&mut self, screen: usize) {
        self.screen = screen;
        self.selected = if screen == REPORTS { self.format } else { 0 };
        self.status.clear();
        if screen == REPORTS {
            self.build_preview();
        }
    }

    pub(crate) fn key(&mut self, code: KeyCode) -> Result<()> {
        if let Some((_, offset)) = &mut self.page {
            match code {
                KeyCode::Esc | KeyCode::Enter | KeyCode::Backspace => self.page = None,
                KeyCode::Down | KeyCode::Char('j') => *offset = offset.saturating_add(1),
                KeyCode::Up | KeyCode::Char('k') => *offset = offset.saturating_sub(1),
                KeyCode::PageDown | KeyCode::Char(' ') => *offset = offset.saturating_add(15),
                KeyCode::PageUp => *offset = offset.saturating_sub(15),
                KeyCode::Home => *offset = 0,
                KeyCode::Char('q') => self.quit = true,
                _ => {}
            }
            return Ok(());
        }
        if self.searching {
            match code {
                KeyCode::Enter => self.searching = false,
                KeyCode::Esc => {
                    self.searching = false;
                    self.search.clear();
                }
                KeyCode::Backspace => {
                    self.search.pop();
                }
                KeyCode::Char(c) if self.search.len() < 60 => self.search.push(c),
                _ => {}
            }
            self.selected = 0;
            return Ok(());
        }
        let last = self.rows().saturating_sub(1);
        match code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Char(c @ '1'..='8') => self.go(c as usize - '1' as usize),
            KeyCode::Tab | KeyCode::Right => self.go((self.screen + 1) % SCREENS.len()),
            KeyCode::BackTab | KeyCode::Left => {
                self.go((self.screen + SCREENS.len() - 1) % SCREENS.len());
            }
            KeyCode::Down | KeyCode::Char('j') => self.selected = (self.selected + 1).min(last),
            KeyCode::Up | KeyCode::Char('k') => self.selected = self.selected.saturating_sub(1),
            KeyCode::PageDown => self.selected = (self.selected + 15).min(last),
            KeyCode::PageUp => self.selected = self.selected.saturating_sub(15),
            KeyCode::Home => self.selected = 0,
            KeyCode::End => self.selected = last,
            KeyCode::Char('/') => {
                self.go(ADVISORIES);
                self.searching = true;
            }
            KeyCode::Char('f') if self.screen == ADVISORIES => {
                self.filter = (self.filter + 1) % FILTERS.len();
                self.selected = 0;
            }
            KeyCode::Esc if self.screen == ADVISORIES => {
                self.search.clear();
                self.filter = 0;
                self.selected = 0;
            }
            KeyCode::Char('r') if self.demo => {
                self.status = "The demo has nothing to download".into();
            }
            KeyCode::Char('r') => self.wants_refresh = true,
            KeyCode::Char('?') => self.page = Some((HELP.into(), 0)),
            KeyCode::Enter => self.open()?,
            _ => {}
        }
        if self.screen == REPORTS && self.format != self.selected {
            self.format = self.selected;
            self.build_preview();
        }
        Ok(())
    }

    /// Enter on the selected row.
    fn open(&mut self) -> Result<()> {
        let mut text = Vec::new();
        match self.screen {
            ADVISORIES => {
                let Some((row, _)) = self.visible().get(self.selected).copied() else {
                    return Ok(());
                };
                let id = row.id.clone();
                cli::show(&id, false, &self.config, &self.store, self.demo, &mut text)?;
            }
            GITHUB => {
                let Some(n) = self.data.notices.get(self.selected) else {
                    return Ok(());
                };
                writeln!(
                    text,
                    "{}  {}  {}\n{}\n\n{}\n\n{}",
                    n.repository,
                    n.severity,
                    n.published,
                    n.cve.as_deref().unwrap_or(&n.id),
                    n.summary,
                    n.url()
                )?;
            }
            SITES => {
                let rows = self.site_rows();
                match rows.get(self.selected) {
                    Some((site, Ok(checked))) => {
                        let one = std::slice::from_ref(*checked);
                        writeln!(text, "== {} ==\n", clean(site, 80))?;
                        check::print(one, true, &mut text)?;
                    }
                    Some((_, Err(error))) => text = error.as_bytes().to_vec(),
                    None => return Ok(()),
                }
            }
            REPORTS => return self.save_report(),
            _ => return Ok(()),
        }
        self.page = Some((String::from_utf8_lossy(&text).into_owned(), 0));
        Ok(())
    }

    fn report(&self) -> Result<String> {
        let title = "WebSentinel: current advisories".into();
        let report = cli::build_report(title, None, &self.config, &self.store, self.demo)?;
        Ok(report::render(&report, FORMATS[self.format].0))
    }

    fn build_preview(&mut self) {
        let text = self.report().unwrap_or_else(|e| format!("{e:#}"));
        self.preview = text.replace("\r\n", "\n");
    }

    /// A new file every time, so nothing is ever overwritten.
    fn save_report(&mut self) -> Result<()> {
        let time = cli::now(self.demo).strftime("%Y%m%d-%H%M%S");
        let name = format!("websentinel-report-{time}.{}", FORMATS[self.format].2);
        let path = std::env::current_dir()?.join(name);
        self.status = match cli::save(&path, &self.report()?, false) {
            Ok(()) => format!("Saved {}", path.display()),
            Err(error) => format!("Not saved: {error:#}"),
        };
        Ok(())
    }

    pub(crate) fn draw(&self, frame: &mut Frame) {
        let [title, tabs, body, footer] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Fill(1),
            Constraint::Length(1),
        ])
        .areas(frame.area());

        let mark = if self.demo {
            "DEMO, all made up"
        } else {
            "local data"
        };
        frame.render_widget(
            Line::from(vec![
                Span::styled("WEBSENTINEL", accent()),
                Span::raw(format!("  kindware.dev  |  {mark}")),
            ]),
            title,
        );
        // Narrow terminals show only the numbers of the other views.
        let narrow = tabs.width < 100;
        let mut spans = Vec::new();
        for (index, name) in SCREENS.iter().enumerate() {
            let style = match index == self.screen {
                true => Style::new().add_modifier(Modifier::REVERSED),
                false => Style::new(),
            };
            let label = match narrow && index != self.screen {
                true => format!("{}", index + 1),
                false => format!("{} {name}", index + 1),
            };
            spans.push(Span::styled(label, style));
            spans.push(Span::raw("  "));
        }
        frame.render_widget(Line::from(spans), tabs);

        match &self.page {
            Some((text, offset)) => {
                let page = Paragraph::new(text.as_str())
                    .block(Block::bordered())
                    .wrap(Wrap { trim: false })
                    .scroll((*offset, 0));
                frame.render_widget(page, body);
            }
            None => match self.screen {
                OVERVIEW => self.overview(frame, body),
                ADVISORIES => self.advisories(frame, body),
                GITHUB => self.github(frame, body),
                SITES => self.sites(frame, body),
                4 => self.releases(frame, body),
                5 => self.sources(frame, body),
                6 => self.settings(frame, body),
                _ => self.reports(frame, body),
            },
        }

        let hint = if !self.status.is_empty() {
            self.status.clone()
        } else if self.page.is_some() {
            "up/down scroll   Esc back   q quit".into()
        } else if self.searching {
            format!("Search: {}_   Enter keep   Esc clear", self.search)
        } else {
            let own = match self.screen {
                ADVISORIES => "Enter details  / search  f filter  ",
                GITHUB | SITES => "Enter details  ",
                REPORTS => "Enter save  ",
                _ => "",
            };
            format!("{own}1-8 views  r sync  ? help  q quit")
        };
        frame.render_widget(Line::styled(hint, Style::new().fg(Color::DarkGray)), footer);
    }

    fn overview(&self, frame: &mut Frame, area: Rect) {
        let count = |wanted: Severity| {
            let all = self.data.advisories.iter();
            all.filter(|(_, v)| v.severity == wanted).count()
        };
        let exploited = self.data.advisories.iter();
        let exploited = exploited.filter(|(r, _)| r.kev_added.is_some()).count();
        let healthy = self.data.sources.iter().filter(|s| !s.is_bad()).count();
        let mut lines = vec![
            Line::from(vec![
                Span::styled(format!("CRITICAL {}  ", count(Severity::Critical)), red()),
                Span::styled(format!("HIGH {}  ", count(Severity::High)), orange()),
                Span::raw(format!("UNSCORED {}  ", count(Severity::Unscored))),
                Span::styled(format!("EXPLOITED {exploited}  "), red()),
                Span::raw(format!("SOURCES {healthy}/{}", self.data.sources.len())),
            ]),
            Line::raw(""),
            Line::styled("YOUR SITES", accent()),
        ];
        if self.data.sites.is_empty() {
            lines.push(Line::raw(
                "  None here. Add [[sites]] to the settings file, shown in view 7.",
            ));
        }
        for (site, result) in self.site_rows() {
            let name = clean(site, 20);
            lines.push(match result {
                Ok(checked) => {
                    let (word, style) = verdict_of(checked);
                    Line::from(vec![
                        Span::raw(format!("  {name:<20} {:<12} ", checked.product)),
                        Span::styled(word, style),
                    ])
                }
                Err(_) => Line::styled(format!("  {name:<20} could not be checked"), orange()),
            });
        }
        lines.push(Line::raw(""));
        lines.push(Line::styled("LATEST CHANGES", accent()));
        for (at, cve, kind) in &self.data.events {
            let day = at.get(..10).unwrap_or(at);
            let kind = kind.replace('_', " ");
            lines.push(Line::raw(format!("  {day}  {cve:<16} {kind}")));
        }
        frame.render_widget(Paragraph::new(lines).block(Block::bordered()), area);
    }

    fn advisories(&self, frame: &mut Frame, area: Rect) {
        let visible = self.visible();
        let rows = visible.iter().map(|(row, verdict)| {
            let exploited = match row.kev_added {
                Some(_) => Span::styled("YES", red()),
                None => Span::raw("-"),
            };
            Row::new([
                Span::raw(row.id.clone()),
                Span::styled(verdict.severity.label(), severity_style(verdict.severity)),
                Span::raw(verdict.score.map_or("?".into(), |s| format!("{s:.1}"))),
                exploited,
                Span::raw(row.title.clone()),
            ])
        });
        let widths = [
            Constraint::Length(16),
            Constraint::Length(9),
            Constraint::Length(4),
            Constraint::Length(4),
            Constraint::Fill(1),
        ];
        let title = format!(
            " {} shown | filter: {} | search: {} ",
            visible.len(),
            FILTERS[self.filter],
            if self.search.is_empty() {
                "-"
            } else {
                &self.search
            }
        );
        let table = Table::new(rows, widths)
            .header(Row::new(["ID", "SEVERITY", "CVSS", "EXPL", "TITLE"]).style(accent()))
            .block(Block::bordered().title(title))
            .row_highlight_style(Style::new().add_modifier(Modifier::REVERSED));
        let mut state = TableState::new().with_selected(self.selected);
        frame.render_stateful_widget(table, area, &mut state);
    }

    fn github(&self, frame: &mut Frame, area: Rect) {
        if self.data.notices.is_empty() {
            let text = "No advisories to show.\n\n\
                        Name your projects in watch.repositories, then press r.\n\
                        Only their published advisory lists are read.";
            let text = Paragraph::new(text).block(Block::bordered());
            frame.render_widget(text, area);
            return;
        }
        let rows = self.data.notices.iter().map(|n| {
            let style = match n.severity.as_str() {
                "CRITICAL" => red(),
                "HIGH" => orange(),
                _ => Style::new(),
            };
            Row::new([
                Span::raw(n.published.clone()),
                Span::styled(n.severity.clone(), style),
                Span::raw(n.repository.clone()),
                Span::raw(n.summary.clone()),
            ])
        });
        let widths = [
            Constraint::Length(10),
            Constraint::Length(8),
            Constraint::Max(30),
            Constraint::Fill(1),
        ];
        let table = Table::new(rows, widths)
            .header(Row::new(["DATE", "SEVERITY", "PROJECT", "SUMMARY"]).style(accent()))
            .block(Block::bordered().title(" from the projects' own GitHub advisories "))
            .row_highlight_style(Style::new().add_modifier(Modifier::REVERSED));
        let mut state = TableState::new().with_selected(self.selected);
        frame.render_stateful_widget(table, area, &mut state);
    }

    fn sites(&self, frame: &mut Frame, area: Rect) {
        let rows = self
            .site_rows()
            .into_iter()
            .map(|(site, result)| match result {
                Ok(checked) => {
                    let (word, style) = verdict_of(checked);
                    let update = checked.notes.iter().find(|n| n.starts_with("UPDATE"));
                    Row::new([
                        Span::raw(clean(site, 30)),
                        Span::raw(format!("{} {}", checked.product, checked.version)),
                        Span::styled(word, style),
                        Span::raw(update.cloned().unwrap_or_default()),
                    ])
                }
                Err(error) => Row::new([
                    Span::raw(clean(site, 30)),
                    Span::raw(""),
                    Span::styled("NOT CHECKED", orange()),
                    Span::raw(clean(error, 200)),
                ]),
            });
        let widths = [
            Constraint::Length(12),
            Constraint::Length(22),
            Constraint::Length(16),
            Constraint::Fill(1),
        ];
        let table = Table::new(rows, widths)
            .header(Row::new(["SITE", "RUNS", "RESULT", "NEXT STEP"]).style(accent()))
            .block(Block::bordered().title(" Enter lists the flaws "))
            .row_highlight_style(Style::new().add_modifier(Modifier::REVERSED));
        let mut state = TableState::new().with_selected(self.selected);
        frame.render_stateful_widget(table, area, &mut state);
    }

    fn releases(&self, frame: &mut Frame, area: Rect) {
        let mut rows = Vec::new();
        for (technology, branches) in &self.data.branches {
            // The newest few lines are the ones anyone can move to or from.
            for branch in branches.iter().take(6) {
                let (word, style) = match branch.supported {
                    true => ("supported", Style::new().fg(Color::Green)),
                    false => ("ENDED", red()),
                };
                rows.push(Row::new([
                    Span::raw(technology.key()),
                    Span::raw(branch.name.clone()),
                    Span::raw(branch.latest.clone()),
                    Span::styled(word, style),
                    Span::raw(branch.ends.clone().unwrap_or_else(|| "-".into())),
                ]));
            }
        }
        let widths = [
            Constraint::Length(13),
            Constraint::Length(6),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Fill(1),
        ];
        let table = Table::new(rows, widths)
            .header(Row::new(["PRODUCT", "LINE", "NEWEST", "FIXES", "UNTIL"]).style(accent()))
            .block(Block::bordered());
        frame.render_widget(table, area);
    }

    fn sources(&self, frame: &mut Frame, area: Rect) {
        let mut lines = Vec::new();
        for source in &self.data.sources {
            let style = match source.is_bad() {
                true => orange(),
                false => Style::new(),
            };
            lines.push(Line::styled(
                format!(
                    "{:<10} {:<13} last complete sync {}",
                    source.name, source.health, source.age
                ),
                style,
            ));
            if let Some(error) = &source.error {
                lines.push(Line::raw(format!("           {}", clean(error, 200))));
            }
            if let Some(at) = source.next_retry {
                lines.push(Line::raw(format!("           waits until {at}")));
            }
        }
        lines.push(Line::raw(""));
        lines.push(Line::raw(
            "This product uses the NVD API but is not endorsed or certified by the NVD.",
        ));
        let text = Paragraph::new(lines)
            .block(Block::bordered())
            .wrap(Wrap { trim: false });
        frame.render_widget(text, area);
    }

    fn settings(&self, frame: &mut Frame, area: Rect) {
        let c = &self.config;
        let yes = |on: bool| if on { "yes" } else { "no" };
        let technologies: Vec<_> = c.watch.technologies().iter().map(|t| t.key()).collect();
        let text = format!(
            "Settings file: {}\n\n\
             Edit it in any text editor, then start the dashboard again.\n\n\
             Watched          {}\n\
             Show from CVSS   {:.1}\n\
             Always exploited {}\n\
             Unscored         {}\n\
             Watch every      {} hours\n\
             Sites            {}\n\
             Desktop notice   {}\n\
             Webhook          {}",
            self.config_file,
            technologies.join(", "),
            c.policy.minimum_cvss,
            yes(c.policy.always_include_kev),
            yes(c.policy.include_unscored),
            c.watch.every_hours,
            c.sites.len(),
            yes(c.notify.desktop),
            if c.notify.webhook_env.is_empty() {
                "none"
            } else {
                &c.notify.webhook_env
            },
        );
        let text = Paragraph::new(text)
            .block(Block::bordered())
            .wrap(Wrap { trim: false });
        frame.render_widget(text, area);
    }

    fn reports(&self, frame: &mut Frame, area: Rect) {
        let [list, preview] =
            Layout::horizontal([Constraint::Length(12), Constraint::Fill(1)]).areas(area);
        let names: Vec<_> = FORMATS
            .iter()
            .enumerate()
            .map(|(index, (_, name, _))| match index == self.format {
                true => Line::styled(*name, Style::new().add_modifier(Modifier::REVERSED)),
                false => Line::raw(*name),
            })
            .collect();
        frame.render_widget(Paragraph::new(names).block(Block::bordered()), list);
        let lines = self.preview.lines().take(usize::from(preview.height));
        let shown: Vec<_> = lines.collect();
        let text = Paragraph::new(shown.join("\n"))
            .block(Block::bordered().title(" preview "))
            .wrap(Wrap { trim: false });
        frame.render_widget(text, preview);
    }
}

const HELP: &str = "KEYS

  1-8, Tab        change view
  up/down, j/k    move
  Enter           open the selected row, or save a report
  /               search advisories
  f               filter advisories
  r               download new data
  Esc             go back
  q               quit

Severity is always written out, so colour is never needed to read it.

WebSentinel by LAZYFROG | kindware.dev";

fn accent() -> Style {
    Style::new()
        .fg(Color::LightGreen)
        .add_modifier(Modifier::BOLD)
}

fn red() -> Style {
    Style::new()
        .fg(Color::LightRed)
        .add_modifier(Modifier::BOLD)
}

fn orange() -> Style {
    Style::new().fg(Color::Yellow)
}

fn severity_style(severity: Severity) -> Style {
    match severity {
        Severity::Critical => red(),
        Severity::High => orange(),
        _ => Style::new(),
    }
}

fn verdict_of(checked: &Checked) -> (String, Style) {
    let found = checked.affected.len();
    let exploited = checked.affected.iter();
    let exploited = exploited
        .filter(|f| f.known_exploited_since.is_some())
        .count();
    if exploited > 0 {
        (format!("{exploited} EXPLOITED"), red())
    } else if !checked.supported {
        ("NO MORE FIXES".into(), red())
    } else if found > 0 {
        (format!("{found} flaws"), orange())
    } else if !checked.unclear.is_empty() {
        (format!("{} unclear", checked.unclear.len()), orange())
    } else {
        ("nothing known".into(), Style::new())
    }
}

enum Progress {
    Step(String),
    Done(Result<u8, String>),
}

/// Runs a sync beside the screen, with its own database connection.
fn refresh(config: Config, paths: Paths) -> Receiver<Progress> {
    let (send, receive) = mpsc::channel();
    std::thread::spawn(move || {
        let steps = send.clone();
        let progress = move |step: &str| {
            let _ = steps.send(Progress::Step(step.into()));
        };
        let result = cli::run_sync(&config, &paths, &progress, &mut std::io::sink());
        let _ = send.send(Progress::Done(result.map_err(|e| format!("{e:#}"))));
    });
    receive
}

pub(crate) fn run(config: Config, store: Storage, paths: Paths, demo: bool) -> Result<()> {
    if !std::io::IsTerminal::is_terminal(&std::io::stdout()) {
        anyhow::bail!("the dashboard needs a terminal");
    }
    let config_file = paths.config.display().to_string();
    let mut app = App::new(config.clone(), store, demo, config_file)?;
    // Also restores the terminal if anything below panics.
    let mut terminal = ratatui::try_init()?;
    let mut running: Option<Receiver<Progress>> = None;
    let result = loop {
        if let Err(error) = terminal.draw(|frame| app.draw(frame)) {
            break Err(error.into());
        }
        let step = || -> Result<()> {
            if event::poll(Duration::from_millis(200))?
                && let Event::Key(key) = event::read()?
                && key.kind == KeyEventKind::Press
            {
                if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
                    app.quit = true;
                } else {
                    app.key(key.code)?;
                }
            }
            if app.wants_refresh {
                app.wants_refresh = false;
                if running.is_none() {
                    app.status = "Syncing...".into();
                    running = Some(refresh(config.clone(), paths.clone()));
                }
            }
            let messages: Vec<_> = running.iter().flat_map(|r| r.try_iter()).collect();
            for message in messages {
                match message {
                    Progress::Step(step) => app.status = format!("Syncing: {step}"),
                    Progress::Done(done) => {
                        running = None;
                        app.reload()?;
                        app.status = match done {
                            Ok(0) => "Sync complete".into(),
                            Ok(_) => "Sync incomplete, see Sources (6)".into(),
                            Err(error) => format!("Sync failed: {error}"),
                        };
                    }
                }
            }
            Ok(())
        }();
        match step {
            Err(error) => break Err(error),
            Ok(()) if app.quit => break Ok(()),
            Ok(()) => {}
        }
    };
    ratatui::restore();
    result
}

#[cfg(test)]
mod tests {
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    use super::*;

    fn app() -> App {
        let store = demo::storage().unwrap();
        App::new(Config::default(), store, true, "demo.toml".into()).unwrap()
    }

    fn screen(app: &App, width: u16, height: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|frame| app.draw(frame)).unwrap();
        let buffer = terminal.backend().buffer();
        let cells: Vec<_> = buffer.content().iter().map(|c| c.symbol()).collect();
        let lines = cells.chunks(usize::from(width));
        lines.map(|l| l.concat() + "\n").collect()
    }

    fn press(app: &mut App, keys: &[KeyCode]) {
        for key in keys {
            app.key(*key).unwrap();
        }
    }

    #[test]
    fn every_view_draws_at_small_and_wide_sizes() {
        let mut app = app();
        let expected = [
            "YOUR SITES",
            "CVE-1900-0001",
            "No advisories to show",
            "demo shop",
            "supported",
            "last complete sync",
            "demo.toml",
            "preview",
        ];
        for (index, text) in expected.iter().enumerate() {
            app.go(index);
            for (width, height) in [(80, 24), (160, 50)] {
                let drawn = screen(&app, width, height);
                assert!(drawn.contains(text), "view {index} at {width}: {drawn}");
                assert!(drawn.contains("DEMO"), "{drawn}");
            }
        }
        // Odd sizes must not crash.
        app.go(ADVISORIES);
        screen(&app, 10, 3);
    }

    #[test]
    fn search_filter_and_details() {
        let mut app = app();
        press(&mut app, &[KeyCode::Char('2'), KeyCode::Char('f')]);
        assert_eq!(app.visible().len(), 1, "only one is exploited");
        press(&mut app, &[KeyCode::Esc, KeyCode::Char('/')]);
        let typed: Vec<_> = "http2".chars().map(KeyCode::Char).collect();
        press(&mut app, &typed);
        press(&mut app, &[KeyCode::Enter]);
        assert_eq!(app.visible()[0].0.id, "CVE-1900-0003");
        press(&mut app, &[KeyCode::Enter]);
        let drawn = screen(&app, 80, 24);
        assert!(drawn.contains("CVE-1900-0003  mod_http2"), "{drawn}");
        press(&mut app, &[KeyCode::Esc, KeyCode::Char('q')]);
        assert!(app.quit);
    }

    #[test]
    fn site_rows_open_their_flaws_and_never_run_past_the_end() {
        let mut app = app();
        press(&mut app, &[KeyCode::Char('4')]);
        press(&mut app, &[KeyCode::Down; 10]);
        assert_eq!(app.selected, app.rows() - 1);
        press(&mut app, &[KeyCode::Home, KeyCode::Enter]);
        let drawn = screen(&app, 80, 24);
        assert!(drawn.contains("UPDATE to 8.2.36"), "{drawn}");
    }

    #[test]
    fn empty_database_says_so_without_claiming_safety() {
        let store = Storage::in_memory().unwrap();
        let app = App::new(Config::default(), store, false, "x".into()).unwrap();
        let drawn = screen(&app, 80, 24);
        assert!(drawn.contains("SOURCES 0/"), "{drawn}");
        assert!(!drawn.to_lowercase().contains("safe"), "{drawn}");
    }
}
