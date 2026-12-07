# Changelog

## 0.1.0

First version.

- Collects PHP, Apache HTTP Server and nginx advisories from the NVD API, using both the issuer's affected-version data and NVD's own analysis.
- Marks anything in CISA's Known Exploited Vulnerabilities catalogue, and keeps tracking it however old it is.
- Records changes: new, rescored, affected versions changed, withdrawn, exploitation confirmed.
- Commands: `init`, `sync`, `advisory list`, `advisory show`, `report daily`, `report export`, `sources status`, `doctor`, and a `--demo` mode.
- Reports in Markdown, BBCode, HTML, CSV and JSON.
