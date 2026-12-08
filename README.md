# WebSentinel

Tell it which **PHP**, **Apache** and **nginx** versions you run. It tells you which known flaws affect them, which of those are being exploited, and what to update to.

It runs on your own machine, never connects to your sites, and is free. By LAZYFROG, from [kindware.dev](https://kindware.dev).

[![Checking a PHP version](https://iili.io/oxbLkRS.png)](https://freeimage.host/i/oxbLkRS)

## Download

Get the file for your system from the [latest release](https://github.com/Brutus1066/websentinel-kindware/releases/latest), unpack it and run `websentinel` in a terminal. There is nothing to install.

| System | File |
|---|---|
| Windows | `windows-x64.zip` |
| Linux | `linux-x64.tar.gz` |
| Linux on 64-bit ARM | `linux-arm64.tar.gz` |

The Windows file is not signed, so Windows may warn about it. `SHA256SUMS.txt` has the checksums, and you can confirm that GitHub built a file from this code:

```sh
gh attestation verify FILE --repo Brutus1066/websentinel-kindware
```

Or install it from [crates.io](https://crates.io/crates/websentinel) with [Rust](https://rustup.rs) 1.89 or newer:

```sh
cargo install websentinel --locked
```

## Usage

```sh
websentinel init      # create the settings file and database
websentinel sync      # download advisories; the first run takes about five minutes
websentinel check php=8.2.33 nginx=1.30.1
```

`websentinel --demo check` shows made-up results without downloading anything:

```
php 8.2.34
  8.2 gets security fixes until 2026-12-31, 24 more days
  UPDATE to 8.2.36, which fixes all 2
  2 known flaws, 0 with confirmed exploitation

  CVE-1900-0001    CRITICAL  9.8  DEMO: session data can lead to remote code execution
                                  42% chance of exploitation in 30 days
```

## Check your servers

**Official releases**, including packages from nginx.org: give the version number.

```sh
websentinel check php=8.4.27 apache-httpd=2.4.70 --os linux
```

**Debian and Ubuntu packages** get fixes without a new upstream version, so the number alone proves nothing. Give the distribution and the full package version (`dpkg-query -W nginx` prints it), and the distribution's own records are used instead:

```sh
websentinel check nginx=1.26.3-3+deb13u1 --distribution debian-13
```

**Several sites**: put them in the settings file once, then just run `websentinel check`. The file has an example, and `websentinel doctor` says where it is.

Each flaw is affected, not affected or unclear. The project's own security page counts most, then the CVE record, then CISA and NVD. If none of them settles it, the flaw is listed as unclear. It is never counted as safe.

## Check your libraries

```sh
websentinel packages composer.lock package-lock.json
```

This covers libraries from Packagist and npm, including Three.js, and gives one version to update to for each.

[![Checking a lock file](https://iili.io/oxbL6fj.png)](https://freeimage.host/i/oxbL6fj)

## Old code, new flaws

Researchers now use AI tools to search code that people stopped looking at long ago, and flaws can sit there for a long time. CVE-2026-123634, fixed in nginx in November 2026, had been there since version 0.6.18 from 2007. No tool can list a flaw before it is found, but three habits limit the damage, and `check` helps with each:

- **Stay on a release that still gets fixes.** It shows the date support ends, when there is one, and warns once it has ended.
- **Update soon.** It names the release to move to and how many of your flaws that fixes.
- **Turn off what you do not use.** It lists the modules and extensions behind your flaws. Name the ones you have turned off with `--unused`, and their flaws are left out.

## Follow the news

```sh
websentinel advisory list
websentinel advisory show CVE-2026-109618
websentinel report daily --format bbcode
```

| Command | What it does |
|---|---|
| `advisory list` | Advisories of the last year that pass your policy, and exploited ones of any age. Filters: `--tech`, `--min-score`, `--kev`, `--all` |
| `advisory show ID` | Affected versions, scores, fixes, CISA's required action and what changed |
| `report daily` | What is new or changed in the last 24 hours (`--hours` to change) |
| `report export` | The same advisories as `advisory list` |
| `sources status` | When each source last worked |
| `doctor` | Checks the installation, without using the network |

Reports come as `markdown`, `bbcode`, `html`, `csv` or `json`. `check`, `packages`, `advisory` and `sources` have `--json`.

An advisory passes your policy when CISA lists it as exploited, its CVSS score is 7.0 or higher, or nobody has scored it yet. You can change all of this in the settings file.

[![One advisory in detail](https://iili.io/oxbLLJV.png)](https://freeimage.host/i/oxbLLJV)

## Be told when something changes

With your sites in the settings file, run:

```sh
websentinel watch
```

It syncs and checks every 6 hours and says only what is new: a flaw that now affects you, one that has started being exploited, a release that stopped getting fixes, or a source that has gone quiet. Messages show on screen, and in the settings file you can add:

- **A desktop notification**: `desktop = true`.
- **Discord, Slack or ntfy**: put the webhook address in an environment variable and write the variable's name as `webhook_env`. Your site names are left out unless you set `send_site_names = true`.

To let your system run it, use `watch --once`. In cron:

```
0 */6 * * * /usr/local/bin/websentinel watch --once
```

In Windows Task Scheduler (use your own path):

```
schtasks /create /tn WebSentinel /sc hourly /mo 6 /tr "C:\Tools\websentinel.exe watch --once"
```

A webhook variable must be visible to whatever runs it. Cron does not read your shell profile.

## Watch the projects you depend on

Many projects publish their security advisories on GitHub, WordPress, Laravel and Composer among them. Name up to 10:

```toml
[watch]
repositories = ["WordPress/wordpress-develop", "composer/composer"]
```

`websentinel github` lists their advisories, and `watch` tells you about new ones. Only the published advisory list is read, never code.

## Dashboard

```sh
websentinel dashboard
```

Everything in one full-screen view: your sites, advisories with search and filters, watched projects, supported releases, source health and reports. Press `r` to sync, `?` for the keys. `websentinel --demo dashboard` tries it with made-up data.

[![The dashboard](https://iili.io/oxyI4tV.png)](https://freeimage.host/i/oxyI4tV)

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Nothing that passes your policy. There may still be unclear ones to look at |
| 1 | It failed |
| 2 | Wrong usage or settings |
| 3 | Data is missing or out of date, or `watch --once` could not check a site or deliver a message |
| 4 | `check` found flaws that pass your policy or a version that no longer gets fixes, or `packages` found any flaw |

A free [NVD API key](https://nvd.nist.gov/developers/request-an-api-key) makes syncing faster. Put it in the `WEBSENTINEL_NVD_KEY` environment variable, never in the settings file.

## Limits

- It is not a scanner. It trusts the versions you give it and does not look at your configuration.
- "No known flaw" means none in these sources. PHP's own list starts in 2023, so for PHP older than 8.2 some flaws are missing.
- Only Apache 2.4 can be checked. NGINX Plus, and distributions other than Debian and Ubuntu, are not supported.
- Third-party Apache and nginx modules are mostly not covered.

## What leaves your computer

There are no accounts and no analytics.

| When | Who is contacted | What is sent |
|---|---|---|
| `sync` | nvd.nist.gov, cisa.gov, mitre.org (for cve.org), first.org, php.net, api.github.com, httpd.apache.org, nginx.org, endoflife.date | Requests for public advisories, and your NVD key to NVD if you set one |
| `sync` with `watch.repositories` | api.github.com | The names of those projects |
| `check` | Nobody | Nothing |
| `check` with Debian or Ubuntu packages | osv.dev | Package name and distribution, not your version |
| `packages` | osv.dev | Names and versions of the libraries that come from npm or Packagist. Others are skipped |
| `watch` with a webhook | The address you gave | Product versions, flaw ids and project names. Site names only if you allow it |

## Data and licence

Data comes from the [NVD](https://nvd.nist.gov), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), the [CVE Program](https://www.cve.org), [EPSS](https://www.first.org/epss/) by FIRST, [OSV](https://osv.dev), [endoflife.date](https://endoflife.date), and the PHP, Apache and nginx projects. This product uses the NVD API but is not endorsed or certified by the NVD.

The code is licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), whichever you prefer.
