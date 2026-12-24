//! Linux distributions. They fix flaws without changing the release number,
//! so their packages must be judged by their own records.

use std::cmp::Ordering;

use crate::domain::Technology;
use crate::version::{Version, compare_packages, compare_rpm, upstream};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Debian,
    Ubuntu,
    Alpine,
    AlmaLinux,
    Rocky,
    RedHat,
}

use Family::{AlmaLinux, Alpine, Debian, RedHat, Rocky, Ubuntu};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Distribution {
    pub family: Family,
    /// `13`, `24.04`, `3.22` or `9`.
    pub release: String,
}

impl Distribution {
    /// Reads `debian-13`, `Ubuntu 24.04` or `rocky-9.6`.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim().to_ascii_lowercase();
        let (name, release) = text.split_once(['-', ' ', ':'])?;
        Self::new(name, release)
    }

    fn new(name: &str, release: &str) -> Option<Self> {
        // How many numbers of the release count: Debian 13.2 is Debian 13.
        let (family, count) = match name {
            "debian" | "raspbian" => (Debian, 1),
            "ubuntu" => (Ubuntu, 2),
            "alpine" => (Alpine, 2),
            "almalinux" | "alma" => (AlmaLinux, 1),
            "rocky" => (Rocky, 1),
            "rhel" | "redhat" => (RedHat, 1),
            _ => return None,
        };
        let release = release.trim().trim_start_matches('v');
        let parts: Vec<&str> = release.split('.').collect();
        let is_number =
            |p: &&str| (1..=2).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit());
        if parts.len() < count || !parts.iter().all(is_number) {
            return None;
        }
        if family == Ubuntu && parts[..2].iter().any(|p| p.len() != 2) {
            return None;
        }
        Some(Self {
            family,
            release: parts[..count].join("."),
        })
    }

    /// From `/etc/os-release`. The error is the name of what it is instead.
    pub fn from_os_release(text: &str) -> Result<Self, String> {
        let get = |key: &str| {
            text.lines().find_map(|line| {
                let value = line.trim().strip_prefix(key)?.strip_prefix('=')?;
                Some(value.trim_matches(['"', '\'']).to_string())
            })
        };
        let release = get("VERSION_ID").unwrap_or_default();
        if let Some(found) = Self::new(&get("ID").unwrap_or_default(), &release) {
            return Ok(found);
        }
        // Linux Mint and others use the packages of the Ubuntu or Debian
        // they are based on, and say which one that is.
        let base = |key, known: &[(&str, &str)], name| {
            let codename = get(key)?;
            let (_, release) = known.iter().find(|(c, _)| *c == codename)?;
            Self::new(name, release)
        };
        base("UBUNTU_CODENAME", &UBUNTU, "ubuntu")
            .or_else(|| base("DEBIAN_CODENAME", &DEBIAN, "debian"))
            .ok_or_else(|| {
                get("PRETTY_NAME")
                    .or_else(|| get("NAME"))
                    .unwrap_or_else(|| "this system".into())
            })
    }

    /// Works out the distribution from the package version alone, when that
    /// leaves no doubt: `deb13u2`, `ubuntu0.24.04.5` or `el9_6.3.alma.1`.
    pub fn from_package(version: &str) -> Option<Self> {
        let digits = |text: &str| -> String {
            text.chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.')
                .collect()
        };
        if let Some((_, rest)) = version.split_once("deb")
            && let Some((release, update)) = rest.split_once('u')
            && update.starts_with(|c: char| c.is_ascii_digit())
        {
            return Self::new("debian", release);
        }
        if let Some((_, rest)) = version.split_once("ubuntu") {
            let digits = digits(rest);
            // `2ubuntu7.3` counts changes, `0ubuntu0.24.04.5` names a release.
            let mut parts = digits.strip_prefix("0.")?.split('.');
            let release = format!("{}.{}", parts.next()?, parts.next()?);
            return Self::new("ubuntu", &release);
        }
        let (_, rest) = version.split_once(".el")?;
        let release = digits(rest);
        let release = release.split('.').next()?;
        match () {
            _ if version.contains(".alma") => Self::new("almalinux", release),
            _ if version.contains(".rocky") => Self::new("rocky", release),
            _ => None,
        }
    }

    pub fn name(&self) -> String {
        let family = match self.family {
            Debian => "Debian",
            Ubuntu => "Ubuntu",
            Alpine => "Alpine",
            AlmaLinux => "AlmaLinux",
            Rocky => "Rocky Linux",
            RedHat => "Red Hat Enterprise Linux",
        };
        format!("{family} {}", self.release)
    }

    /// The name to ask OSV for.
    pub fn ecosystem(&self) -> String {
        let release = &self.release;
        match self.family {
            Debian => format!("Debian:{release}"),
            Ubuntu => {
                let is_lts = release.strip_suffix(".04").is_some_and(|year| {
                    let year: u32 = year.parse().unwrap_or(1);
                    year.is_multiple_of(2)
                });
                format!("Ubuntu:{release}{}", if is_lts { ":LTS" } else { "" })
            }
            Alpine => format!("Alpine:v{release}"),
            AlmaLinux => format!("AlmaLinux:{release}"),
            Rocky => format!("Rocky Linux:{release}"),
            // Every part of Red Hat has a name of its own, see `covers`.
            RedHat => "Red Hat".into(),
        }
    }

    /// Whether a record for this OSV ecosystem is about this distribution.
    pub fn covers(&self, ecosystem: &str) -> bool {
        if self.family != RedHat {
            return ecosystem == self.ecosystem();
        }
        // `enterprise_linux:9::appstream`, but `enterprise_linux:10.2`.
        ecosystem
            .strip_prefix("Red Hat:enterprise_linux:")
            .and_then(|rest| rest.strip_prefix(self.release.as_str()))
            .is_some_and(|rest| rest.is_empty() || rest.starts_with([':', '.']))
    }

    /// The source package of a product, when it was not read from the system.
    pub fn package(&self, product: Technology, version: &Version) -> String {
        match (product, self.family) {
            (Technology::Nginx, _) => "nginx".into(),
            (Technology::ApacheHttpd, Debian | Ubuntu | Alpine) => "apache2".into(),
            (Technology::ApacheHttpd, _) => "httpd".into(),
            (Technology::Php, Debian | Ubuntu) => format!("php{}", version.branch()),
            (Technology::Php, Alpine) => format!("php{}", version.branch().replace('.', "")),
            (Technology::Php, _) => "php".into(),
        }
    }

    pub fn is_rpm(&self) -> bool {
        matches!(self.family, AlmaLinux | Rocky | RedHat)
    }

    /// Debian and Ubuntu publish a verdict for every flaw. The others only
    /// say what they fixed, so their silence proves nothing.
    pub fn lists_every_flaw(&self) -> bool {
        matches!(self.family, Debian | Ubuntu)
    }

    pub fn compare(&self, a: &str, b: &str) -> Ordering {
        if self.is_rpm() {
            // `rpm -q` leaves out the epoch, the `2:` in front. Without this
            // a patched package would count as older than its own fix.
            match (a.split_once(':'), b.split_once(':')) {
                (Some((_, a)), None) => compare_rpm(a, b),
                (None, Some((_, b))) => compare_rpm(a, b),
                _ => compare_rpm(a, b),
            }
        } else {
            compare_packages(a, b)
        }
    }

    /// Red Hat ships several release lines of one package side by side, each
    /// with fixes of its own. A fix only counts within its line.
    pub fn is_same_line(&self, a: &str, b: &str) -> bool {
        let line = |v: &str| Version::parse(upstream(v)).map(|v| v.branch());
        !self.is_rpm() || line(a) == line(b)
    }

    /// Its page at endoflife.date.
    pub fn lifecycle_url(&self) -> String {
        let name = match self.family {
            Debian => "debian",
            Ubuntu => "ubuntu",
            Alpine => "alpine-linux",
            AlmaLinux => "almalinux",
            Rocky => "rocky-linux",
            RedHat => "rhel",
        };
        format!("https://endoflife.date/api/v1/products/{name}/")
    }

    /// What installs the fixes for these packages.
    pub fn update_command(&self, packages: &[String]) -> String {
        let packages = packages.join(" ");
        match self.family {
            Debian | Ubuntu => {
                format!("sudo apt update && sudo apt install --only-upgrade {packages}")
            }
            Alpine => format!("apk upgrade --update-cache {packages}"),
            _ => format!("sudo dnf upgrade {packages}"),
        }
    }
}

const UBUNTU: [(&str, &str); 5] = [
    ("bionic", "18.04"),
    ("focal", "20.04"),
    ("jammy", "22.04"),
    ("noble", "24.04"),
    ("resolute", "26.04"),
];
const DEBIAN: [(&str, &str); 4] = [
    ("buster", "10"),
    ("bullseye", "11"),
    ("bookworm", "12"),
    ("trixie", "13"),
];

/// Packages from nginx.org, Ondřej Surý, Remi and others. They follow the
/// project's own releases, and a distribution's records say nothing about
/// them.
pub fn is_third_party(version: &str) -> bool {
    let known = ["deb", "rc", "beta", "alpha", "ubuntu"];
    [".gbp", "sury", ".remi", ".ngx"]
        .iter()
        .any(|mark| version.contains(mark))
        // nginx.org ends in `~trixie`. Distributions have a number or
        // `deb13u1` after the `~`.
        || version.split('~').skip(1).any(|part| {
            part.starts_with(|c: char| c.is_ascii_alphabetic())
                && !known.iter().any(|k| part.starts_with(k))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> Option<String> {
        Distribution::parse(text).map(|d| d.ecosystem())
    }

    #[test]
    fn names_distributions() {
        for (text, expected) in [
            ("debian-13", "Debian:13"),
            ("Debian 13.2", "Debian:13"),
            ("ubuntu-24.04", "Ubuntu:24.04:LTS"),
            ("ubuntu-25.04", "Ubuntu:25.04"),
            ("ubuntu-25.10", "Ubuntu:25.10"),
            ("alpine-3.22.1", "Alpine:v3.22"),
            ("almalinux-9.6", "AlmaLinux:9"),
            ("rocky-10", "Rocky Linux:10"),
        ] {
            assert_eq!(name(text).as_deref(), Some(expected), "{text}");
        }
        for bad in [
            "debian",
            "debian-trixie",
            "fedora-43",
            "ubuntu-24",
            "ubuntu-24.4",
            "alpine-3",
            "debian-",
            "rocky-9.x",
        ] {
            assert_eq!(name(bad), None, "{bad}");
        }
    }

    #[test]
    fn red_hat_covers_only_its_own_main_releases() {
        let nine = Distribution::parse("rhel-9").unwrap();
        assert!(nine.covers("Red Hat:enterprise_linux:9::appstream"));
        assert!(!nine.covers("Red Hat:rhel_eus:9.4::appstream"));
        let ten = Distribution::parse("rhel-10.1").unwrap();
        assert!(ten.covers("Red Hat:enterprise_linux:10.2"));
        assert!(!ten.covers("Red Hat:enterprise_linux:9::appstream"));
        let one = Distribution {
            family: RedHat,
            release: "1".into(),
        };
        assert!(!one.covers("Red Hat:enterprise_linux:10.2"));
    }

    #[test]
    fn a_missing_epoch_does_not_matter_for_rpm() {
        let nine = Distribution::parse("rocky-9").unwrap();
        let fix = "2:1.20.1-32.el9_9.2";
        assert!(nine.compare("1.20.1-32.el9_9.2", fix).is_eq());
        assert!(nine.compare("1.20.1-32.el9_9.1", fix).is_lt());
        assert!(nine.compare("1:1.24.0-1.el9", fix).is_lt());
        // On Debian it is always printed.
        let debian = Distribution::parse("debian-13").unwrap();
        assert!(debian.compare("9.0-1", "1:1.0-1").is_lt());
    }

    #[test]
    fn reads_os_release() {
        let read = |text| Distribution::from_os_release(text).map(|d| d.name());
        assert_eq!(
            read("PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nVERSION_ID=\"13\"\nID=debian\n"),
            Ok("Debian 13".into())
        );
        assert_eq!(
            read("ID=\"almalinux\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.6\"\n"),
            Ok("AlmaLinux 9".into())
        );
        assert_eq!(
            read("ID=linuxmint\nVERSION_ID=\"22.1\"\nUBUNTU_CODENAME=noble\n"),
            Ok("Ubuntu 24.04".into())
        );
        // Debian testing has no number, and Fedora no records at OSV.
        assert_eq!(
            read("PRETTY_NAME=\"Debian GNU/Linux forky/sid\"\nID=debian\n"),
            Err("Debian GNU/Linux forky/sid".into())
        );
        assert_eq!(
            read("NAME=\"Fedora Linux\"\nVERSION_ID=43\nID=fedora\n"),
            Err("Fedora Linux".into())
        );
        assert_eq!(read(""), Err("this system".into()));
    }

    #[test]
    fn guesses_only_what_the_version_says() {
        let guess = |v| Distribution::from_package(v).map(|d| d.name());
        assert_eq!(guess("1.26.3-3+deb13u1").as_deref(), Some("Debian 13"));
        assert_eq!(guess("8.2.7-1~deb12u1").as_deref(), Some("Debian 12"));
        assert_eq!(
            guess("8.3.6-0ubuntu0.24.04.5").as_deref(),
            Some("Ubuntu 24.04")
        );
        assert_eq!(
            guess("8.0.30-8.el9_9.3.alma.2").as_deref(),
            Some("AlmaLinux 9")
        );
        for unknown in [
            "1.24.0-2ubuntu7.3",
            "1.26.3-3",
            "1.20.1-22.el9_6.3",
            "1.28.0-r3",
        ] {
            assert_eq!(guess(unknown), None, "{unknown}");
        }
    }

    #[test]
    fn knows_packages_from_elsewhere() {
        for yes in [
            "1.30.7-1~trixie",
            "8.4.28-1+0~20261120.1+debian13~1.gbpabc",
            // Judged by Ubuntu's records until 0.3, which call it fixed.
            "8.3.14-1+ubuntu24.04.1+deb.sury.org+1",
            "8.3.20-1.el9.remi",
            "1.28.0-1.el9.ngx",
        ] {
            assert!(is_third_party(yes), "{yes}");
        }
        for no in [
            "1.26.3-3+deb13u1",
            "2.4.62-1~deb12u2",
            "1.24.0-2ubuntu7.3",
            "8.0.30-8.el9_9.3.alma.2",
            "1.28.0-r3",
        ] {
            assert!(!is_third_party(no), "{no}");
        }
    }
}
