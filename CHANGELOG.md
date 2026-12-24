# Changelog

## 1.0.0

- **`websentinel` alone finds the PHP, Apache and nginx on this computer and checks them.** It reads the package manager's records and the program files, and starts none of them. `init` and `sync` are no longer needed first.
- **A first answer takes about 20 seconds instead of five minutes.** A check downloads only what it needs. Compared with the full download on 27 releases, it lists the same flaws. `--offline` uses what is there.
- **Fixed: PHP packages by Ondřej Surý for Ubuntu could look safe.** Versions such as `8.3.14-1+ubuntu24.04.1+deb.sury.org+1` were judged by Ubuntu's records, which are about another package: 1 known flaw instead of 64. They now count as the release they are. Please check them again.
- Versions can be pasted as programs print them: `nginx/1.26.3`, `PHP 8.4.11 (cli)`, or a whole `Server` line. `apache=` and `httpd=` work too.
- Packages of Alpine, AlmaLinux, Rocky and Red Hat are judged by their own fixes. Debian and Ubuntu versions that name their release no longer need `--distribution`.
- It says when a distribution itself no longer gets fixes, and for packages on this computer the command that updates them.
- `watch` and the dashboard include this computer. `this_computer = false` in the settings turns that off.
- **Changed exit codes**, now the same as in the other Kindware tools: 0 nothing, 1 flaws found (was 4), 2 could not check (was 1, 2 or 3).
- `check --jsonl` prints the findings in the format all Kindware tools share.
- Builds for macOS, and installers for Linux, macOS and Windows.
- `sync` takes about half as long.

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
