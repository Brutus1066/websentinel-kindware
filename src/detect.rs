//! Finds PHP, Apache and nginx on this computer: from the records of the
//! package manager, and by reading the version out of the program files.
//! The programs themselves are never started.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::distro::{Distribution, is_third_party};
use crate::domain::Technology;
use crate::version::{Version, upstream};

/// More than any of these programs is. PHP 8 for Windows has 10 MB.
const MAX_FILE: u64 = 200 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub product: Technology,
    pub build: Build,
    /// Program files or packages, for the reader.
    pub places: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Build {
    /// Follows the project's own releases.
    Release { version: String },
    /// From the distribution, which adds fixes of its own.
    Package {
        distribution: Distribution,
        source: String,
        version: String,
        installed: Vec<String>,
    },
    /// From a distribution without public records, named here. It may have
    /// fixed flaws that the version number does not show.
    Patched { version: String, by: String },
    /// Something is there, but not what version.
    Unknown(String),
}

/// Everything found, the same thing in two places only once.
pub fn this_computer() -> Vec<Found> {
    if cfg!(windows) {
        let variable = |name: &str| std::env::var_os(name).map(PathBuf::from);
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        let mut folders = path_folders();
        folders.extend(windows_folders(
            Path::new(&format!("{drive}\\")),
            variable("USERPROFILE").as_deref(),
            variable("LOCALAPPDATA").as_deref(),
        ));
        return merge(windows_programs(&folders));
    }
    let root = Path::new("/");
    let rpm = || {
        let format = "%{NAME}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\t%{SOURCERPM}\\t%{VENDOR}\\n";
        let output = Command::new("/usr/bin/rpm")
            .args(["-qa", "--qf", format])
            .output()
            .ok()?;
        Some(String::from_utf8_lossy(&output.stdout).into_owned())
    };
    let mut found = packages(root, rpm);
    let packaged: BTreeSet<_> = found.iter().map(|f| f.product).collect();
    found.extend(unix_programs(root, &path_folders(), &packaged));
    merge(found)
}

fn path_folders() -> Vec<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .filter(|p| p.is_absolute())
        // Windows folders inside WSL: slow, and another computer's programs.
        .filter(|p| cfg!(windows) || !p.starts_with("/mnt"))
        .collect()
}

fn merge(all: Vec<Found>) -> Vec<Found> {
    let mut merged: Vec<Found> = Vec::new();
    for found in all {
        match merged
            .iter_mut()
            .find(|m| m.product == found.product && m.build == found.build)
        {
            Some(same) => {
                for place in found.places {
                    if !same.places.contains(&place) {
                        same.places.push(place);
                    }
                }
            }
            None => merged.push(found),
        }
    }
    merged.sort_by_key(|f| f.product);
    merged
}

// ---- Package managers ----

/// One installed package that contains the program itself.
struct Package {
    product: Technology,
    name: String,
    source: String,
    version: String,
    is_foreign: bool,
}

/// Whether a package holds the program, and not just its documentation.
fn holds(name: &str) -> Option<Technology> {
    let is_version = |v: &str| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    match name {
        "nginx" | "nginx-core" | "nginx-light" | "nginx-full" | "nginx-extras"
        | "nginx-mainline" | "ea-nginx" => return Some(Technology::Nginx),
        "apache2" | "apache2-bin" | "httpd" | "httpd-core" | "ea-apache24" => {
            return Some(Technology::ApacheHttpd);
        }
        _ => {}
    }
    // php, php84, php8.4-fpm, php84-cgi, php-cli, libapache2-mod-php8.4
    let rest = name
        .strip_prefix("libapache2-mod-php")
        .or_else(|| name.strip_prefix("php"))?;
    let (version, part) = rest.split_once('-').unwrap_or((rest, ""));
    let has_program = matches!(part, "" | "cli" | "fpm" | "cgi" | "apache2");
    ((version.is_empty() || is_version(version)) && has_program).then_some(Technology::Php)
}

fn packages(root: &Path, rpm: impl Fn() -> Option<String>) -> Vec<Found> {
    let read = |path: &str| std::fs::read(root.join(path)).ok();
    let text = |bytes: Vec<u8>| String::from_utf8_lossy(&bytes).into_owned();
    let release = read("etc/os-release")
        .or_else(|| read("usr/lib/os-release"))
        .map(text)
        .unwrap_or_default();
    let distribution = Distribution::from_os_release(&release);
    let all = if let Some(status) = read("var/lib/dpkg/status") {
        dpkg(&text(status))
    } else if let Some(installed) =
        read("lib/apk/db/installed").or_else(|| read("usr/lib/apk/db/installed"))
    {
        apk(&text(installed))
    } else if root.join("usr/bin/rpm").exists() {
        rpm().map(|list| self::rpm(&list)).unwrap_or_default()
    } else {
        Vec::new()
    };

    let mut found: Vec<Found> = Vec::new();
    for package in all {
        let build = match &distribution {
            _ if package.is_foreign || is_third_party(&package.version) => Build::Release {
                version: upstream(&package.version).into(),
            },
            Ok(distribution) => {
                let same = found.iter_mut().find_map(|f| match &mut f.build {
                    Build::Package {
                        source,
                        version,
                        installed,
                        ..
                    } if *source == package.source && *version == package.version => {
                        Some((installed, &mut f.places))
                    }
                    _ => None,
                });
                if let Some((installed, places)) = same {
                    places.push(format!("package {}", package.name));
                    installed.push(package.name);
                    continue;
                }
                Build::Package {
                    distribution: distribution.clone(),
                    source: package.source,
                    version: package.version,
                    installed: vec![package.name.clone()],
                }
            }
            Err(name) => Build::Patched {
                version: upstream(&package.version).into(),
                by: name.clone(),
            },
        };
        found.push(Found {
            product: package.product,
            build,
            places: vec![format!("package {}", package.name)],
        });
    }
    found
}

fn dpkg(status: &str) -> Vec<Package> {
    let mut found = Vec::new();
    for entry in status.split("\n\n") {
        let field = |name: &str| {
            entry.lines().find_map(|line| {
                let value = line.strip_prefix(name)?.strip_prefix(':')?;
                Some(value.trim())
            })
        };
        let (Some(name), Some(own)) = (field("Package"), field("Version")) else {
            continue;
        };
        let is_installed = field("Status").is_some_and(|s| s.ends_with(" installed"));
        let Some(product) = holds(name).filter(|_| is_installed) else {
            continue;
        };
        // Written `php8.4 (8.4.29-1)` when it differs from the package's own.
        let (source, version) = match field("Source").unwrap_or(name).split_once(" (") {
            Some((source, version)) => (source, version.trim_end_matches(')')),
            None => (field("Source").unwrap_or(name), own),
        };
        // `apache2` holds only the settings, `php8.4` nothing at all. `php-cli` 2:8.4+96
        // only asks for `php8.4-cli`.
        let is_empty = name == "apache2"
            || source == "php-defaults"
            || (name.starts_with("php") && !name.contains('-'));
        if is_empty {
            continue;
        }
        found.push(Package {
            product,
            name: name.into(),
            source: source.into(),
            version: version.into(),
            is_foreign: false,
        });
    }
    found
}

fn apk(installed: &str) -> Vec<Package> {
    let mut found = Vec::new();
    for entry in installed.split("\n\n") {
        let field = |name: &str| entry.lines().find_map(|line| line.strip_prefix(name));
        let (Some(name), Some(version)) = (field("P:"), field("V:")) else {
            continue;
        };
        let Some(product) = holds(name) else { continue };
        let maintainer = field("m:").unwrap_or("").to_lowercase();
        found.push(Package {
            product,
            name: name.into(),
            source: field("o:").unwrap_or(name).into(),
            version: version.into(),
            // The official nginx image uses nginx.org's packages.
            is_foreign: maintainer.contains("nginx-packaging"),
        });
    }
    found
}

fn rpm(list: &str) -> Vec<Package> {
    let own = ["Red Hat", "AlmaLinux", "Rocky"];
    let mut found = Vec::new();
    for line in list.lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        let [name, version, source, vendor] = fields[..] else {
            continue;
        };
        let Some(product) = holds(name) else { continue };
        // `httpd-2.4.62-18.el9_9.1.src.rpm`
        let source = source.rsplitn(3, '-').nth(2).unwrap_or(name);
        found.push(Package {
            product,
            name: name.into(),
            source: source.into(),
            version: version.strip_prefix("0:").unwrap_or(version).into(),
            is_foreign: name.starts_with("ea-") || !own.iter().any(|v| vendor.starts_with(v)),
        });
    }
    found
}

// ---- Program files ----

/// Folders with a `*` where control panels and builds put a version.
const UNIX: [&str; 26] = [
    "usr/local/bin",
    "usr/local/sbin",
    "usr/bin",
    "usr/sbin",
    "usr/local/nginx/sbin",
    "usr/local/openresty/nginx/sbin",
    "usr/local/apache2/bin",
    "opt/remi/*/root/usr/bin",
    "opt/remi/*/root/usr/sbin",
    "opt/cpanel/*/root/usr/bin",
    "opt/cpanel/*/root/usr/sbin",
    "opt/plesk/php/*/bin",
    "opt/plesk/php/*/sbin",
    "opt/lampp/bin",
    "opt/lampp/sbin",
    "www/server/php/*/bin",
    "www/server/php/*/sbin",
    "www/server/nginx/sbin",
    "www/server/apache/bin",
    "opt/homebrew/Cellar/*/*/bin",
    "opt/homebrew/Cellar/*/*/sbin",
    "usr/local/Cellar/*/*/bin",
    "usr/local/Cellar/*/*/sbin",
    "home/linuxbrew/.linuxbrew/Cellar/*/*/bin",
    "home/linuxbrew/.linuxbrew/Cellar/*/*/sbin",
    "Applications/XAMPP/xamppfiles/bin",
];

fn unix_programs(root: &Path, path: &[PathBuf], packaged: &BTreeSet<Technology>) -> Vec<Found> {
    let mut folders: Vec<PathBuf> = UNIX.iter().flat_map(|p| expand(root, p)).collect();
    folders.extend(path.iter().cloned());
    let mut seen = BTreeSet::new();
    let mut found = Vec::new();
    let system: Vec<PathBuf> = ["usr/bin", "usr/sbin", "bin", "sbin"]
        .iter()
        .filter_map(|p| std::fs::canonicalize(root.join(p)).ok())
        .collect();
    let by = std::fs::read_to_string(root.join("etc/os-release"))
        .ok()
        .map(|text| match Distribution::from_os_release(&text) {
            Ok(distribution) => distribution.name(),
            Err(name) => name,
        });
    for folder in folders {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(product) = program(&name) else {
                continue;
            };
            // Follows `/usr/bin/php` to `/usr/bin/php8.4`, to read it once.
            let Ok(file) = std::fs::canonicalize(entry.path()) else {
                continue;
            };
            let is_system = file.parent().is_some_and(|p| system.iter().any(|s| s == p));
            if !seen.insert(file.clone()) || (is_system && packaged.contains(&product)) {
                continue;
            }
            // Every Mac has an Apache there, switched off and Apple's to update.
            if is_system && cfg!(target_os = "macos") {
                continue;
            }
            let build = match (read_program(&file, product), &by) {
                (Some(Build::Release { version }), Some(by)) if is_system => Build::Patched {
                    version,
                    by: by.clone(),
                },
                (Some(build), _) => build,
                // A script that starts the real one.
                (None, _) => continue,
            };
            found.push(Found {
                product,
                build,
                places: vec![file.display().to_string()],
            });
        }
    }
    found
}

/// php, php8.4, php-fpm8.4, php84, nginx, httpd, apache2
fn program(name: &str) -> Option<Technology> {
    match name {
        "nginx" => Some(Technology::Nginx),
        "httpd" | "apache2" => Some(Technology::ApacheHttpd),
        _ => {
            let rest = name.strip_prefix("php")?;
            let rest = ["-fpm", "-cgi", "-cli"]
                .iter()
                .find_map(|part| rest.strip_prefix(part))
                .unwrap_or(rest);
            rest.bytes()
                .all(|b| b.is_ascii_digit() || b == b'.')
                .then_some(Technology::Php)
        }
    }
}

/// Replaces each `*` with the folders that are there.
fn expand(root: &Path, pattern: &str) -> Vec<PathBuf> {
    let mut found = vec![root.to_path_buf()];
    for part in pattern.split('/') {
        found = match part.strip_suffix('*') {
            None => found.into_iter().map(|f| f.join(part)).collect(),
            Some(start) => found
                .iter()
                .filter_map(|folder| std::fs::read_dir(folder).ok())
                .flat_map(|entries| entries.flatten())
                .filter(|e| {
                    let name = e.file_name().to_string_lossy().to_lowercase();
                    name.starts_with(&start.to_lowercase())
                })
                .map(|e| e.path())
                .collect(),
        };
    }
    found.retain(|f| f.is_dir());
    found.sort();
    found
}

const WINDOWS: [&str; 17] = [
    "xampp/php",
    "xampp/apache/bin",
    "laragon/bin/php/*",
    "laragon/bin/apache/*/bin",
    "laragon/bin/nginx/*",
    "wamp64/bin/php/*",
    "wamp64/bin/apache/*/bin",
    "wamp/bin/php/*",
    "wamp/bin/apache/*/bin",
    "php*",
    "tools/php*",
    "nginx*",
    "tools/nginx*",
    "Apache24/bin",
    "tools/Apache24/bin",
    "Program Files/PHP/*",
    "Program Files/nginx*",
];

fn windows_folders(drive: &Path, user: Option<&Path>, local: Option<&Path>) -> Vec<PathBuf> {
    let mut folders: Vec<PathBuf> = WINDOWS.iter().flat_map(|p| expand(drive, p)).collect();
    if let Some(user) = user {
        for pattern in [
            "scoop/apps/php*/current",
            "scoop/apps/nginx*/current",
            "scoop/apps/apache*/current/bin",
            ".config/herd/bin/php*",
        ] {
            folders.extend(expand(user, pattern));
        }
    }
    if let Some(local) = local {
        folders.extend(expand(local, "Microsoft/WinGet/Packages/PHP.*"));
        folders.extend(expand(local, "Microsoft/WinGet/Packages/nginxinc.*/*"));
    }
    folders
}

/// On Windows the version is in a library next to a small program.
fn windows_programs(folders: &[PathBuf]) -> Vec<Found> {
    let mut seen = BTreeSet::new();
    let mut found = Vec::new();
    for folder in folders {
        for (product, program, holders) in [
            (
                Technology::Php,
                "php.exe",
                &[
                    "php8ts.dll",
                    "php8.dll",
                    "php7ts.dll",
                    "php7.dll",
                    "php5ts.dll",
                    "php5.dll",
                ][..],
            ),
            (Technology::ApacheHttpd, "httpd.exe", &["libhttpd.dll"][..]),
            (Technology::Nginx, "nginx.exe", &["nginx.exe"][..]),
        ] {
            let program = folder.join(program);
            if !program.is_file() || !seen.insert(std::fs::canonicalize(&program).ok()) {
                continue;
            }
            let holder = holders.iter().map(|h| folder.join(h)).find(|h| h.is_file());
            let build = match holder {
                Some(holder) => match read_program(&holder, product) {
                    Some(build) => build,
                    None => continue,
                },
                // PHP can also be built as a single file.
                None => match read_program(&program, product) {
                    Some(build) => build,
                    None => continue,
                },
            };
            found.push(Found {
                product,
                build,
                places: vec![program.display().to_string()],
            });
        }
    }
    found
}

/// Reads the version a program would print. `None` when the file is only a
/// script or a small starter for another one.
fn read_program(file: &Path, product: Technology) -> Option<Build> {
    let length = std::fs::metadata(file).ok()?.len();
    if length > MAX_FILE {
        return Some(Build::Unknown("the file is too large to read".into()));
    }
    let data = match std::fs::read(file) {
        Ok(data) => data,
        Err(error) => return Some(Build::Unknown(format!("it cannot be read: {error}"))),
    };
    let marks: &[&str] = match product {
        Technology::Php => &["PHP/"],
        Technology::ApacheHttpd => &["Apache/"],
        // OpenResty 1.27.1.2 is nginx 1.27.1.
        Technology::Nginx => &["nginx/", "openresty/"],
    };
    let versions: BTreeSet<String> = marks.iter().flat_map(|m| marked(&data, m)).collect();
    let mut versions = versions.into_iter();
    match (versions.next(), versions.next()) {
        (Some(version), None) => Some(Build::Release { version }),
        (Some(_), Some(_)) => Some(Build::Unknown("it names more than one version".into())),
        // Debian's smallest, Apache, has 700 kB.
        (None, _) if length < 100 * 1024 || data.starts_with(b"#!") => None,
        (None, _) => Some(Build::Unknown("the file does not say its version".into())),
    }
}

/// Every full release number that follows `mark`.
fn marked(data: &[u8], mark: &str) -> Vec<String> {
    let mark = mark.as_bytes();
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(next) = data[at..].iter().position(|b| *b == mark[0]) {
        at += next;
        if let Some(rest) = data[at..].strip_prefix(mark) {
            let end = rest
                .iter()
                .take(30)
                .position(|b| !b.is_ascii_alphanumeric() && *b != b'.' && *b != b'-');
            let text = String::from_utf8_lossy(&rest[..end.unwrap_or(0)]).into_owned();
            let numbers = text.split('.').take(3).collect::<Vec<_>>();
            if numbers.len() == 3 && Version::parse(&text).is_some() {
                found.push(numbers.join("."));
            }
        }
        at += 1;
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use Technology::{ApacheHttpd, Nginx, Php};

    fn write(root: &Path, path: &str, content: &[u8]) {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    fn binary(text: &str) -> Vec<u8> {
        let mut data = vec![0u8; 200 * 1024];
        data.extend_from_slice(text.as_bytes());
        data.extend_from_slice(&[0; 64]);
        data
    }

    fn short(found: &[Found]) -> Vec<(Technology, String)> {
        found
            .iter()
            .map(|f| {
                let text = match &f.build {
                    Build::Release { version } => version.clone(),
                    Build::Package {
                        distribution,
                        source,
                        version,
                        installed,
                    } => format!(
                        "{source} {version} on {} as {}",
                        distribution.name(),
                        installed.join("+")
                    ),
                    Build::Patched { version, by } => format!("{version} by {by}"),
                    Build::Unknown(why) => why.clone(),
                };
                (f.product, text)
            })
            .collect()
    }

    fn dpkg_entry(name: &str, source: &str, version: &str, status: &str) -> String {
        let source = match source {
            "" => String::new(),
            source => format!("Source: {source}\n"),
        };
        format!("Package: {name}\nStatus: {status}\n{source}Version: {version}\nDescription: x\n\n")
    }

    #[test]
    fn debian_packages_are_named_by_their_source() {
        let dir = tempfile::tempdir().unwrap();
        let ok = "install ok installed";
        let status = [
            dpkg_entry("nginx", "", "1.26.3-3+deb13u11", ok),
            dpkg_entry("nginx-common", "nginx", "1.26.3-3+deb13u11", ok),
            dpkg_entry("php8.4", "", "8.4.29-1~deb13u1", ok),
            dpkg_entry("php8.4-cli", "php8.4", "8.4.29-1~deb13u1", ok),
            dpkg_entry("php8.4-fpm", "php8.4", "8.4.29-1~deb13u1", ok),
            dpkg_entry("php8.4-mysql", "php8.4", "8.4.29-1~deb13u1", ok),
            dpkg_entry("php-cli", "php-defaults (96)", "2:8.4+96", ok),
            dpkg_entry("libapache2-mod-php", "php-defaults (96)", "2:8.4+96", ok),
            dpkg_entry(
                "php8.3-fpm",
                "php8.3",
                "8.3.14-1+0~20261120.1+debian13~1.gbp1",
                ok,
            ),
            dpkg_entry(
                "apache2-bin",
                "apache2",
                "2.4.72-1~deb13u1",
                "deinstall ok config-files",
            ),
        ]
        .concat();
        write(dir.path(), "var/lib/dpkg/status", status.as_bytes());
        write(
            dir.path(),
            "etc/os-release",
            b"ID=debian\nVERSION_ID=\"13\"\n",
        );
        assert_eq!(
            short(&packages(dir.path(), || None)),
            [
                (
                    Nginx,
                    "nginx 1.26.3-3+deb13u11 on Debian 13 as nginx".into()
                ),
                (
                    Php,
                    "php8.4 8.4.29-1~deb13u1 on Debian 13 as php8.4-cli+php8.4-fpm".into()
                ),
                // From Ondřej Surý, so by its release.
                (Php, "8.3.14".into()),
            ]
        );
        // Without a number there are no records to use.
        write(dir.path(), "etc/os-release", b"NAME=Kali\nID=kali\n");
        assert_eq!(
            short(&packages(dir.path(), || None))[0],
            (Nginx, "1.26.3 by Kali".into())
        );
    }

    #[test]
    fn alpine_and_red_hat_packages() {
        let dir = tempfile::tempdir().unwrap();
        let installed = "P:nginx\nV:1.28.3-r8\no:nginx\nm:Someone <a@alpinelinux.org>\n\n\
                         P:php84-fpm\nV:8.4.27-r0\no:php84\n\n\
                         P:php84-pdo\nV:8.4.27-r0\no:php84\n\n";
        write(dir.path(), "lib/apk/db/installed", installed.as_bytes());
        write(
            dir.path(),
            "etc/os-release",
            b"ID=alpine\nVERSION_ID=3.22.2\n",
        );
        assert_eq!(
            short(&packages(dir.path(), || None)),
            [
                (Nginx, "nginx 1.28.3-r8 on Alpine 3.22 as nginx".into()),
                (Php, "php84 8.4.27-r0 on Alpine 3.22 as php84-fpm".into()),
            ]
        );

        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "usr/bin/rpm", b"");
        write(
            dir.path(),
            "etc/os-release",
            b"ID=\"rocky\"\nVERSION_ID=\"9.6\"\n",
        );
        let list = "httpd-core\t0:2.4.62-7.el9\thttpd-2.4.62-7.el9.src.rpm\tRocky Enterprise Software Foundation\n\
                    nginx-core\t2:1.20.1-22.el9_6.3\tnginx-1.20.1-22.el9_6.3.src.rpm\tRocky Enterprise Software Foundation\n\
                    php-fpm\t0:8.3.20-1.el9.remi\tphp-8.3.20-1.el9.remi.src.rpm\tRemi's RPM repository\n\
                    bash\t0:5.1.8-9.el9\tbash-5.1.8-9.el9.src.rpm\tRocky Enterprise Software Foundation\n";
        assert_eq!(
            short(&packages(dir.path(), || Some(list.into()))),
            [
                (
                    ApacheHttpd,
                    "httpd 2.4.62-7.el9 on Rocky Linux 9 as httpd-core".into()
                ),
                (
                    Nginx,
                    "nginx 2:1.20.1-22.el9_6.3 on Rocky Linux 9 as nginx-core".into()
                ),
                (Php, "8.3.20".into()),
            ]
        );
    }

    #[test]
    fn reads_versions_out_of_programs() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(root, "usr/sbin/nginx", &binary("nginx/1.26.3"));
        write(
            root,
            "usr/local/sbin/nginx",
            &binary("x\0nginx/1.31.2\0nginx/1.31.2"),
        );
        write(
            root,
            "usr/local/bin/php",
            b"#!/bin/sh\nexec /opt/php \"$@\"\n",
        );
        write(
            root,
            "usr/local/openresty/nginx/sbin/nginx",
            &binary("openresty/1.27.1.2"),
        );
        write(
            root,
            "opt/cpanel/ea-php83/root/usr/bin/php",
            &binary("X-Powered-By: PHP/8.3.36"),
        );
        write(
            root,
            "opt/cpanel/ea-php83/root/usr/bin/php-config",
            b"#!/bin/sh",
        );
        write(root, "www/server/apache/bin/httpd", &binary("no version"));
        write(root, "etc/os-release", b"NAME=\"Arch Linux\"\nID=arch\n");
        let packaged = BTreeSet::from([Nginx]);
        let mut found = short(&merge(unix_programs(root, &[], &packaged)));
        found.sort();
        assert_eq!(
            found,
            [
                (Php, "8.3.36".into()),
                (ApacheHttpd, "the file does not say its version".into()),
                (Nginx, "1.27.1".into()),
                (Nginx, "1.31.2".into()),
            ]
        );
        if !cfg!(target_os = "macos") {
            let found = short(&unix_programs(root, &[], &BTreeSet::new()));
            assert!(
                found.contains(&(Nginx, "1.26.3 by Arch Linux".into())),
                "{found:?}"
            );
        }
    }

    #[test]
    fn reads_windows_folders() {
        let dir = tempfile::tempdir().unwrap();
        let drive = dir.path();
        write(drive, "xampp/php/php.exe", b"MZ");
        write(drive, "xampp/php/php8ts.dll", &binary("PHP/8.3.36"));
        write(drive, "xampp/apache/bin/httpd.exe", b"MZ");
        write(
            drive,
            "xampp/apache/bin/libhttpd.dll",
            &binary("Apache/2.4.65"),
        );
        write(drive, "laragon/bin/php/php-8.3.36/php.exe", b"MZ");
        write(
            drive,
            "laragon/bin/php/php-8.3.36/php8.dll",
            &binary("PHP/8.3.36"),
        );
        write(drive, "nginx-1.30.7/nginx.exe", &binary("nginx/1.30.7"));
        write(drive, "phpstorm/readme.txt", b"");
        let folders = windows_folders(drive, None, None);
        let found = merge(windows_programs(&folders));
        assert_eq!(
            short(&found),
            [
                (Php, "8.3.36".into()),
                (ApacheHttpd, "2.4.65".into()),
                (Nginx, "1.30.7".into()),
            ]
        );
        assert_eq!(found[0].places.len(), 2, "{found:?}");
    }

    #[test]
    fn a_program_that_names_two_versions_is_not_guessed() {
        assert_eq!(marked(b"nginx/1.26.3 nginx/x.y", "nginx/"), ["1.26.3"]);
        assert_eq!(marked(b"PHP/8.4", "PHP/"), Vec::<String>::new());
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "nginx", &binary("nginx/1.26.3 nginx/1.28.0 "));
        let build = read_program(&dir.path().join("nginx"), Nginx);
        assert!(matches!(build, Some(Build::Unknown(_))), "{build:?}");
    }
}
