# WebSentinel

Which known flaws are in the **PHP**, **Apache** and **nginx** you run, which of them are being exploited, and what fixes them?

Type `websentinel`. It finds the ones on that computer and tells you, in about 20 seconds the first time and right away after that. No setup, no account.

![WebSentinel on a computer with an old PHP: 28 known flaws, the most urgent first, and the release that fixes them all](https://raw.githubusercontent.com/Brutus1066/websentinel-kindware/main/docs/websentinel.png)

It runs on your own machine, never connects to your sites, and changes nothing. By LAZYFROG, from [kindware.dev](https://kindware.dev).

## Install

On Linux and macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/Brutus1066/websentinel-kindware/main/install.sh | sh
```

On Windows, in PowerShell:

```powershell
irm https://raw.githubusercontent.com/Brutus1066/websentinel-kindware/main/install.ps1 | iex
```

Both check the SHA-256 of what they download. Or take a file from the [latest release](https://github.com/Brutus1066/websentinel-kindware/releases/latest), or use `cargo install websentinel --locked` with Rust 1.89 or newer. You can confirm that GitHub built a file from this code:

```sh
gh attestation verify FILE --repo Brutus1066/websentinel-kindware
```

## Use

```sh
websentinel                                  # this computer
websentinel check nginx/1.26.3 php=8.4.11    # another one: type or paste its versions
websentinel check "PHP 8.4.11 (cli)" --all   # everything, also the less urgent
websentinel --demo                           # made-up results, without the network
```

**On this computer** it reads the records of the package manager and the version inside the program files. It starts none of those programs. It knows packages of Debian, Ubuntu, Alpine, AlmaLinux, Rocky and Red Hat, builds in `/usr/local`, Homebrew, cPanel, Plesk, Remi and aaPanel, and on Windows XAMPP, Laragon, WampServer, Scoop and WinGet. What it finds but cannot read is listed as not checked.

**Packages of a Linux distribution** get fixes without a new release number, so `nginx 1.26.3` alone proves nothing. The distribution's own records are used instead. For another computer, give the full package version, and the distribution if the version does not name it:

```sh
websentinel check nginx=1.26.3-3+deb13u1
websentinel check nginx=1.20.1-22.el9_6.3 --distribution rocky-9
```

| Where from | How it is judged |
|---|---|
| Official releases, nginx.org, Surý, Remi | By the project's own list of flaws |
| Debian, Ubuntu | By their records, which cover every flaw |
| Alpine | By its fixes. What it has not fixed counts as open |
| AlmaLinux, Rocky, Red Hat | By their fixes. What they have not mentioned is listed as unclear, because it may not apply |

**Several sites**: `websentinel init` creates a settings file with an example. Put your sites in it, and `websentinel` checks them too.

Each flaw is affected, not affected or unclear. The project's own security page counts most, then the CVE record, then CISA and NVD. If none of them settles it, the flaw is listed as unclear. It is never counted as safe.

## Check your libraries

```sh
websentinel packages composer.lock package-lock.json
```

This covers libraries from Packagist and npm, including Three.js, and gives one version to update to for each.

## Old code, new flaws

Researchers now use AI tools to search code that people stopped looking at long ago, and flaws can sit there for a long time. CVE-2026-123634, fixed in nginx in November 2026, had been there since version 0.6.18 from 2007. No tool can list a flaw before it is found, but three habits limit the damage, and `check` helps with each:

- **Stay on a release that still gets fixes.** It shows the date support ends, when there is one, and warns once it has ended.
- **Update soon.** It names the release to move to and how many of your flaws that fixes.
- **Turn off what you do not use.** It lists the modules and extensions behind your flaws. Name the ones you have turned off with `--unused`, and their flaws are left out.

## Follow the news

```sh
websentinel sync      # downloads everything; two to three minutes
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

Reports come as `markdown`, `bbcode`, `html`, `csv` or `json`. `check`, `packages`, `advisory` and `sources` have `--json`. `check --jsonl` prints one finding per line in the format all Kindware tools share.

An advisory passes your policy when CISA lists it as exploited, its CVSS score is 7.0 or higher, or nobody has scored it yet. You can change all of this in the settings file.

[![One advisory in detail](https://iili.io/oxbLLJV.png)](https://freeimage.host/i/oxbLLJV)

## Be told when something changes

```sh
websentinel watch
```

It checks this computer and the sites in your settings every 6 hours and says only what is new: a flaw that now affects you, one that has started being exploited, a release that stopped getting fixes, or a source that has gone quiet. Messages show on screen, and in the settings file you can add:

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
| 1 | `check` found flaws that pass your policy or a version that no longer gets fixes, or `packages` found any flaw |
| 2 | It could not check: wrong usage, missing or outdated data, or a message that `watch --once` could not deliver |

These are the same in all Kindware tools. Up to 0.3, flaws gave 4 and missing data 3.

A free [NVD API key](https://nvd.nist.gov/developers/request-an-api-key) makes `sync` faster. Put it in the `WEBSENTINEL_NVD_KEY` environment variable, never in the settings file.

## Limits

- It is not a scanner. It looks at versions, not at your configuration.
- It does not look inside containers. Run it in the container, or paste what `docker exec NAME nginx -v` prints.
- A program that was updated but not restarted still runs the old version. Only the installed one is seen.
- The Apache that comes with macOS is left out, because only Apple can update it.
- "No known flaw" means none in these sources. PHP's own list starts in 2023, so for PHP older than 8.2 some flaws are missing.
- Only Apache 2.4 can be checked, and NGINX Plus cannot. Packages of other distributions are judged by their release number, which can list flaws they have already fixed. It says so.
- Third-party Apache and nginx modules are mostly not covered.

## What leaves your computer

There are no accounts and no analytics.

| When | Who is contacted | What is sent |
|---|---|---|
| `websentinel`, `check` | php.net, httpd.apache.org or nginx.org, api.github.com, cisa.gov, endoflife.date, mitre.org (for cve.org), first.org, sometimes nvd.nist.gov | Requests for their public lists, at most once a day, and the ids of the flaws it found |
| the same, with packages of a distribution | osv.dev | Package name and distribution, not your version |
| `check --offline` | Nobody | Nothing |
| `sync`, `watch` | The same, and always nvd.nist.gov | Requests for public advisories, and your NVD key to NVD if you set one |
| `sync` with `watch.repositories` | api.github.com | The names of those projects |
| `packages` | osv.dev | Names and versions of the libraries that come from npm or Packagist. Others are skipped |
| `watch` with a webhook | The address you gave | Product versions, flaw ids and project names. Site names only if you allow it |

## Data and licence

Data comes from the [NVD](https://nvd.nist.gov), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), the [CVE Program](https://www.cve.org), [EPSS](https://www.first.org/epss/) by FIRST, [OSV](https://osv.dev), [endoflife.date](https://endoflife.date), and the PHP, Apache and nginx projects. This product uses the NVD API but is not endorsed or certified by the NVD.

The code is licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), whichever you prefer.
