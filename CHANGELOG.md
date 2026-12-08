# Changelog

## 0.3.0

- `watch` syncs and checks your sites on a timer and says what is new, once. Desktop, Discord, Slack and ntfy notifications are optional.
- `dashboard`, a full-screen terminal view of everything.
- `github` follows the security advisories of up to 10 GitHub projects you name.
- A PHP release line that came out after a flaw was fixed in the older lines is no longer listed as unclear for it.
- Your 0.2 database is backed up and upgraded by the next `sync`.

## 0.2.0

- `check` compares the PHP, Apache and nginx versions you run with every known flaw, and names the release to update to. It covers official releases and Debian and Ubuntu packages, for versions you type or sites in the settings file.
- `packages` checks the libraries in `composer.lock` and `package-lock.json`, which includes Three.js.
- New sources: the security pages of PHP, Apache and nginx, full records from cve.org, EPSS exploitation estimates, and the dates support ends.
- Ready-made downloads for Windows and Linux.
- `advisory list` and `report export` show the last year, because the new sources go back to 2006. `--all` shows everything.
- An advisory keeps its withdrawn status when a slower source still lists it.
- Your 0.1 database is backed up and upgraded by the next `sync`.

## 0.1.0

First version.

- Collects PHP, Apache HTTP Server and nginx advisories from the NVD API, using both the issuer's affected-version data and NVD's own analysis.
- Marks anything in CISA's Known Exploited Vulnerabilities catalogue, and keeps tracking it however old it is.
- Records changes: new, rescored, affected versions changed, withdrawn, exploitation confirmed.
- Commands: `init`, `sync`, `advisory list`, `advisory show`, `report daily`, `report export`, `sources status`, `doctor`, and a `--demo` mode.
- Reports in Markdown, BBCode, HTML, CSV and JSON.
