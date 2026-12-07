# WebSentinel

Watches public security advisories for the software your websites run on: **PHP**, **Apache HTTP Server** and **nginx**.

It runs on your own machine, keeps its history in a local SQLite file, and shows what matters first: what CISA says is being exploited, then everything above your severity threshold.

By LAZYFROG, free from [kindware.dev](https://kindware.dev).

[![The advisory list](https://iili.io/oxDOL6g.png)](https://freeimage.host/i/oxDOL6g)

## Install

You need [Rust](https://rustup.rs) 1.89 or newer. On Windows, rustup will also ask for the Microsoft C++ build tools.

```sh
cargo install --git https://github.com/Brutus1066/websentinel-kindware --locked
```

## Use

```sh
websentinel init      # create the settings file and database
websentinel sync      # download advisories (the first run takes a few minutes)
websentinel advisory list
websentinel advisory show CVE-2024-4577
websentinel report daily --format bbcode
```

Want to look around first? Add `--demo` to `advisory`, `report` or `sources` to see made-up data without downloading anything.

| Command | What it does |
|---|---|
| `advisory list` | Advisories that pass your policy. Filters: `--tech`, `--min-score`, `--kev`, `--all`, `--json` |
| `advisory show ID` | Affected versions, scores, fixes, CISA's required action and what changed |
| `report daily` | What is new or changed in the last 24 hours (`--hours` to change) |
| `report export` | Everything that passes your policy |
| `sources status` | When each source last worked |
| `doctor` | Checks the installation, without using the network |

Reports come as `markdown`, `bbcode`, `html`, `csv` or `json`. Add `--output FILE` to save one; an existing file is only replaced with `--force`.

[![One advisory in detail](https://iili.io/oxDOm9R.png)](https://freeimage.host/i/oxDOm9R)
[![A forum-ready BBCode report](https://iili.io/oxDOpup.png)](https://freeimage.host/i/oxDOpup)

## What decides what you see

An advisory is shown when CISA lists it as exploited, or its CVSS score meets your threshold (7.0 by default), or nobody has scored it yet. If the vendor and NVD disagree, it is shown when either one meets the threshold. All of this can be changed in the settings file that `init` creates; `doctor` tells you where it is.

## Syncing

NVD limits how fast it can be asked. A free [NVD API key](https://nvd.nist.gov/developers/request-an-api-key) makes syncing faster: put it in the `WEBSENTINEL_NVD_KEY` environment variable, never in the settings file. To sync regularly, run `websentinel sync` from Task Scheduler or cron.

Exit codes: `0` success, `1` failure, `2` invalid usage or settings, `3` incomplete sync (what arrived is kept).

## What it is not

- **Not a scanner.** It never connects to your sites or anyone else's, and never downloads exploit code.
- **Not an all-clear.** It does not yet compare advisories with the versions you run. Nothing listed does not mean nothing is wrong.
- **Not distribution-aware.** Linux distributions often fix flaws without changing the version number. Check your distribution's own notices.
- Product matching is exact but not perfect, and some third-party modules can appear.

## Privacy

It sends requests to two places only, `services.nvd.nist.gov` and `www.cisa.gov`, and nothing about you or your sites goes with them. No accounts, no analytics.

## Planned

More sources (GitHub advisories, OSV, EPSS, vendor pages), Three.js, site profiles with version matching, a terminal dashboard and notifications.

## Data and licence

Advisory data comes from the [National Vulnerability Database](https://nvd.nist.gov) and the [CISA KEV catalogue](https://www.cisa.gov/known-exploited-vulnerabilities-catalog). This product uses the NVD API but is not endorsed or certified by the NVD.

The code is licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), whichever you prefer.
