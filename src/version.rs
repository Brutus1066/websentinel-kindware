//! Upstream release numbers and Debian package versions.

use std::cmp::Ordering;
use std::fmt;

/// A release of PHP, Apache httpd or nginx, such as `8.2.33` or `8.6.0RC2`.
#[derive(Debug, Clone)]
pub struct Version {
    parts: Vec<u64>,
    prerelease: bool,
}

impl Version {
    /// Accepts plain release numbers only. Anything else is `None`, because a
    /// wrong guess here would turn into a wrong answer about safety.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        let text = text.strip_prefix('v').unwrap_or(text);
        let end = text
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(text.len());
        let (number, rest) = text.split_at(end);
        let rest = rest.trim_start_matches(['-', '~']).to_ascii_lowercase();
        let prerelease = ["rc", "alpha", "beta", "dev"]
            .iter()
            .any(|p| rest.starts_with(p));
        if !rest.is_empty() && !prerelease {
            return None;
        }
        let parts: Vec<u64> = number
            .split('.')
            .map(|p| p.parse().ok())
            .collect::<Option<_>>()?;
        (parts.len() <= 6).then_some(Self { parts, prerelease })
    }

    /// The release line that gets its own fixes: `8.2`, `1.30`, `2.4`.
    pub fn branch(&self) -> String {
        format!("{}.{}", self.part(0), self.part(1))
    }

    /// Whether this is within a line written like `8.2.*`.
    pub fn is_within(&self, line: &Version) -> bool {
        (0..line.parts.len()).all(|i| self.part(i) == line.part(i))
    }

    fn part(&self, index: usize) -> u64 {
        self.parts.get(index).copied().unwrap_or(0)
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        let length = self.parts.len().max(other.parts.len());
        (0..length)
            .map(|i| self.part(i).cmp(&other.part(i)))
            .find(|o| o.is_ne())
            .unwrap_or(Ordering::Equal)
            .then(other.prerelease.cmp(&self.prerelease))
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Version {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for Version {}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let parts: Vec<_> = self.parts.iter().map(u64::to_string).collect();
        write!(f, "{}", parts.join("."))?;
        if self.prerelease {
            write!(f, " (prerelease)")?;
        }
        Ok(())
    }
}

/// The upstream release inside a package version: `1:8.4.11-1~deb13u1` is
/// `8.4.11`.
pub fn upstream(package: &str) -> &str {
    let text = package.split_once(':').map_or(package, |(_, rest)| rest);
    let end = text
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(text.len());
    &text[..end]
}

/// Orders Debian and Ubuntu package versions the way dpkg does.
pub fn compare_packages(a: &str, b: &str) -> Ordering {
    let split = |v: &str| {
        let (epoch, rest) = match v.split_once(':') {
            Some((epoch, rest)) => (epoch.parse().unwrap_or(0u64), rest.to_string()),
            None => (0, v.to_string()),
        };
        let (version, revision) = match rest.rsplit_once('-') {
            Some((version, revision)) => (version.to_string(), revision.to_string()),
            None => (rest, String::new()),
        };
        (epoch, version, revision)
    };
    let (a, b) = (split(a), split(b));
    a.0.cmp(&b.0)
        .then_with(|| compare_part(a.1.as_bytes(), b.1.as_bytes()))
        .then_with(|| compare_part(a.2.as_bytes(), b.2.as_bytes()))
}

/// deb-version(7): alternate between text, where `~` sorts before even the
/// end and letters before symbols, and numbers.
fn compare_part(mut a: &[u8], mut b: &[u8]) -> Ordering {
    fn weight(text: &[u8]) -> i32 {
        match text.first() {
            Some(b'~') => -1,
            Some(c) if c.is_ascii_alphabetic() => i32::from(*c),
            Some(c) if !c.is_ascii_digit() => i32::from(*c) + 256,
            _ => 0,
        }
    }
    fn number<'a>(text: &mut &'a [u8]) -> &'a [u8] {
        let end = text
            .iter()
            .position(|c| !c.is_ascii_digit())
            .unwrap_or(text.len());
        let (digits, rest) = text.split_at(end);
        *text = rest;
        let zeros = digits.iter().take_while(|c| **c == b'0').count();
        &digits[zeros..]
    }
    while !a.is_empty() || !b.is_empty() {
        while weight(a) != 0 || weight(b) != 0 {
            let order = weight(a).cmp(&weight(b));
            if order.is_ne() {
                return order;
            }
            a = &a[1..];
            b = &b[1..];
        }
        let (x, y) = (number(&mut a), number(&mut b));
        let order = x.len().cmp(&y.len()).then_with(|| x.cmp(y));
        if order.is_ne() {
            return order;
        }
    }
    Ordering::Equal
}

/// Orders package versions the way rpm does: pieces of digits or letters are
/// compared one by one, and what stands between them does not count.
pub fn compare_rpm(a: &str, b: &str) -> Ordering {
    let split = |v: &str| {
        let (epoch, rest) = match v.split_once(':') {
            Some((epoch, rest)) => (epoch.parse().unwrap_or(0u64), rest.to_string()),
            None => (0, v.to_string()),
        };
        let (version, release) = match rest.split_once('-') {
            Some((version, release)) => (version.to_string(), release.to_string()),
            None => (rest, String::new()),
        };
        (epoch, version, release)
    };
    let (a, b) = (split(a), split(b));
    a.0.cmp(&b.0)
        .then_with(|| compare_rpm_part(a.1.as_bytes(), b.1.as_bytes()))
        .then_with(|| compare_rpm_part(a.2.as_bytes(), b.2.as_bytes()))
}

fn compare_rpm_part(mut a: &[u8], mut b: &[u8]) -> Ordering {
    fn skip(text: &[u8]) -> &[u8] {
        let is_piece = |c: &u8| c.is_ascii_alphanumeric() || matches!(c, b'~' | b'^');
        &text[text.iter().position(is_piece).unwrap_or(text.len())..]
    }
    fn piece<'a>(text: &mut &'a [u8]) -> (bool, &'a [u8]) {
        let is_number = text.first().is_some_and(u8::is_ascii_digit);
        let in_piece = |c: &u8| match is_number {
            true => c.is_ascii_digit(),
            false => c.is_ascii_alphabetic(),
        };
        let end = text.iter().position(|c| !in_piece(c)).unwrap_or(text.len());
        let (piece, rest) = text.split_at(end);
        *text = rest;
        let zeros = match is_number {
            true => piece.iter().take_while(|c| **c == b'0').count(),
            false => 0,
        };
        (is_number, &piece[zeros..])
    }
    loop {
        (a, b) = (skip(a), skip(b));
        // `~` sorts before everything, even the end.
        match (a.first() == Some(&b'~'), b.first() == Some(&b'~')) {
            (true, true) => {
                (a, b) = (&a[1..], &b[1..]);
                continue;
            }
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            (false, false) => {}
        }
        // `^` sorts after the end, but before anything else.
        match (a.first() == Some(&b'^'), b.first() == Some(&b'^')) {
            (true, true) => {
                (a, b) = (&a[1..], &b[1..]);
                continue;
            }
            (true, false) if b.is_empty() => return Ordering::Greater,
            (true, false) => return Ordering::Less,
            (false, true) if a.is_empty() => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            (false, false) => {}
        }
        if a.is_empty() || b.is_empty() {
            return a.len().cmp(&b.len());
        }
        let ((a_is_number, x), (b_is_number, y)) = (piece(&mut a), piece(&mut b));
        let order = match (a_is_number, b_is_number) {
            (true, true) => x.len().cmp(&y.len()).then_with(|| x.cmp(y)),
            (false, false) => x.cmp(y),
            // A number is newer than letters.
            (number, _) => number.cmp(&!number),
        };
        if order.is_ne() {
            return order;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(text: &str) -> Version {
        Version::parse(text).unwrap()
    }

    #[test]
    fn orders_releases() {
        assert!(v("8.2.9") < v("8.2.10"));
        assert!(v("2.4") == v("2.4.0"));
        assert!(v("8.6.0RC2") < v("8.6.0"));
        assert!(v("8.6.0-beta1") > v("8.5.99"));
        assert_eq!(v("1.30.7").branch(), "1.30");
        assert!(v("8.2.33").is_within(&v("8.2")));
        assert!(!v("8.20.1").is_within(&v("8.2")));
    }

    #[test]
    fn refuses_to_guess() {
        for text in [
            "",
            "n/a",
            "unspecified",
            "8.2.x",
            "R33",
            "8..2",
            "8.2.33-1+deb12u1",
        ] {
            assert!(Version::parse(text).is_none(), "{text}");
        }
    }

    #[test]
    fn orders_packages_like_dpkg() {
        for (low, high) in [
            ("1.26.3-3", "1.26.3-3+deb13u1"),
            ("1.26.3-3+deb13u9", "1.26.3-3+deb13u10"),
            ("8.4.28-1~deb13u1", "8.4.28-1"),
            ("8.4.11-1", "8.4.28-1~deb13u1"),
            ("1.24.0-2ubuntu7.3", "1.24.0-2ubuntu7.10"),
            ("9.0-1", "1:1.0-1"),
            ("1.0~rc1-1", "1.0-1"),
        ] {
            assert_eq!(compare_packages(low, high), Ordering::Less, "{low} {high}");
            assert_eq!(compare_packages(high, low), Ordering::Greater);
        }
        assert_eq!(compare_packages("1.0-01", "1.0-1"), Ordering::Equal);
        assert_eq!(upstream("1:8.4.11-1~deb13u1"), "8.4.11");
        assert_eq!(upstream("2.4.62"), "2.4.62");
    }

    #[test]
    fn orders_packages_like_rpm() {
        for (low, high) in [
            ("1.20.1-22.el9_6.3", "1.20.1-22.el9_6.10"),
            ("1.20.1-22.el9", "1.20.1-22.el9_6.3"),
            (
                "2:1.20.1-32.el9_9.1.rocky.0.1",
                "2:1.20.1-32.el9_9.2.rocky.0.1",
            ),
            ("2.4.62-1.el9", "1:2.4.1-1.el9"),
            ("8.0.30-8.el9_9.3", "8.0.30-8.el9_9.3.alma.2"),
            ("8.0.9-1.el9", "8.0.30-1.el9"),
            ("1.0~rc1-1", "1.0-1"),
            ("1.0-1", "1.0^git1-1"),
            ("1.0^git1-1", "1.0.1-1"),
            ("1.0a-1", "1.0.1-1"),
        ] {
            assert_eq!(compare_rpm(low, high), Ordering::Less, "{low} {high}");
            assert_eq!(compare_rpm(high, low), Ordering::Greater);
        }
        assert_eq!(compare_rpm("0:1.0-1", "1.0-01"), Ordering::Equal);
    }
}
