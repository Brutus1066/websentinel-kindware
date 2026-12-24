//! Reads versions the way people copy them: `nginx/1.26.3`, the first line
//! of `php -v`, or a whole `Server` header.

use crate::domain::Technology;

/// A version, and who built it if the text says so.
#[derive(Debug, PartialEq, Eq)]
pub struct Reading {
    pub version: String,
    pub vendor: Option<String>,
}

/// Names people use for a product.
pub fn product(name: &str) -> Option<Technology> {
    match name.trim().to_ascii_lowercase().as_str() {
        "php" => Some(Technology::Php),
        "apache-httpd" | "apache" | "apache2" | "httpd" => Some(Technology::ApacheHttpd),
        "nginx" => Some(Technology::Nginx),
        _ => None,
    }
}

/// Reads the arguments of `check`. A shell splits an unquoted `PHP 8.4.11
/// (cli)` into several, so all without a `=` are read as one text.
pub fn arguments(all: &[String]) -> Result<Vec<(Technology, String)>, String> {
    let mut found = Vec::new();
    let mut rest = Vec::new();
    for text in all {
        match text.split_once('=') {
            Some((name, version)) => {
                let supported = Technology::ALL.map(Technology::key).join(", ");
                let product = product(name).ok_or_else(|| {
                    format!("{name:?} is not supported; choose from: {supported}")
                })?;
                found.push((product, version.trim().to_string()));
            }
            None => rest.push(text.as_str()),
        }
    }
    let rest = rest.join(" ");
    if !rest.is_empty() {
        let copied = copied(&rest);
        if copied.is_empty() {
            return Err(format!(
                "{rest:?} names no product with a version; write it like php=8.4.28 or nginx/1.30.8"
            ));
        }
        found.extend(copied);
    }
    Ok(found)
}

fn copied(text: &str) -> Vec<(Technology, String)> {
    let words: Vec<&str> = text
        .split_whitespace()
        .map(|w| w.trim_matches([',', ';', '"', '\'']))
        .collect();
    let starts_with_digit = |w: &str| w.starts_with(|c: char| c.is_ascii_digit());
    let mut found = Vec::new();
    for (at, word) in words.iter().enumerate() {
        let (name, version, next) = match word.split_once('/') {
            Some((name, version)) => (name, version, at + 1),
            None => (*word, words.get(at + 1).copied().unwrap_or(""), at + 2),
        };
        let Some(product) = product(name).filter(|_| starts_with_digit(version)) else {
            continue;
        };
        let vendor = words.get(next).filter(|w| vendor(w).is_some());
        let text = [Some(&version), vendor].into_iter().flatten();
        found.push((product, text.copied().collect::<Vec<_>>().join(" ")));
    }
    found
}

/// Reads the version of a product that is already known.
pub fn version(product: Technology, text: &str) -> Reading {
    let text = text.trim();
    let text = match copied(text).into_iter().find(|(p, _)| *p == product) {
        Some((_, copied)) => copied,
        None => text.to_string(),
    };
    match text.split_once(' ') {
        Some((version, rest)) if vendor(rest).is_some() => Reading {
            version: version.into(),
            vendor: vendor(rest).map(String::from),
        },
        _ => Reading {
            version: text,
            vendor: None,
        },
    }
}

/// `(Debian)`, but not `(cli)` or `(Unix)`.
fn vendor(text: &str) -> Option<&str> {
    let name = text.strip_prefix('(')?.trim_end_matches(')');
    let known = [
        "Debian",
        "Ubuntu",
        "Raspbian",
        "AlmaLinux",
        "Rocky",
        "Red",
        "CentOS",
        "Fedora",
        "Amazon",
        "Oracle",
        "SUSE",
        "openSUSE",
        "Alpine",
    ];
    known
        .into_iter()
        .find(|k| name.split(' ').next() == Some(k))
}

#[cfg(test)]
mod tests {
    use super::*;
    use Technology::{ApacheHttpd, Nginx, Php};

    fn read(all: &[&str]) -> Vec<(Technology, String)> {
        let all: Vec<_> = all.iter().map(|s| s.to_string()).collect();
        arguments(&all).unwrap()
    }

    fn one(product: Technology, version: &str) -> Vec<(Technology, String)> {
        vec![(product, version.into())]
    }

    #[test]
    fn reads_what_programs_print() {
        assert_eq!(read(&["nginx/1.26.3"]), one(Nginx, "1.26.3"));
        assert_eq!(
            read(&["nginx version: nginx/1.24.0 (Ubuntu)"]),
            one(Nginx, "1.24.0 (Ubuntu)")
        );
        assert_eq!(
            read(&["Server version: Apache/2.4.65 (Unix)"]),
            one(ApacheHttpd, "2.4.65")
        );
        let php = "PHP 8.4.11 (cli) (built: Aug  3 2025 07:32:21) (NTS)\n\
                   Copyright (c) The PHP Group\nZend Engine v4.4.11, Copyright (c) Zend\n    \
                   with Zend OPcache v8.4.11, Copyright (c), by Zend Technologies";
        assert_eq!(read(&[php]), one(Php, "8.4.11"));
        // What is left after a shell split it.
        assert_eq!(
            read(&["PHP", "8.4.11-1~deb13u1"]),
            one(Php, "8.4.11-1~deb13u1")
        );
        assert_eq!(
            read(&["Apache/2.4.58 (Win64) OpenSSL/3.1.3 PHP/8.2.12"]),
            [(ApacheHttpd, "2.4.58".into()), (Php, "8.2.12".into())]
        );
    }

    #[test]
    fn reads_names_people_use() {
        for name in ["apache-httpd", "apache", "apache2", "httpd", "Apache"] {
            assert_eq!(
                read(&[&format!("{name}=2.4.65")]),
                one(ApacheHttpd, "2.4.65")
            );
        }
        for bad in [
            "8.4.11",
            "php",
            "tomcat=9.0.1",
            "openssl/3.1.3",
            "nginx/latest",
        ] {
            assert!(arguments(&[bad.into()]).is_err(), "{bad}");
        }
    }

    #[test]
    fn notices_who_built_it() {
        let read = |p, text| {
            let r = version(p, text);
            (r.version, r.vendor)
        };
        let is = |v: &str, by: Option<&str>| (v.to_string(), by.map(String::from));
        assert_eq!(read(Nginx, "nginx/1.26.3"), is("1.26.3", None));
        assert_eq!(
            read(ApacheHttpd, "Apache/2.4.65 (Debian)"),
            is("2.4.65", Some("Debian"))
        );
        assert_eq!(
            read(ApacheHttpd, "2.4.65 (Debian)"),
            is("2.4.65", Some("Debian"))
        );
        assert_eq!(read(Php, "PHP 8.4.11 (cli)"), is("8.4.11", None));
        // Left as it is, for the error message.
        assert_eq!(read(Php, "PHP latest"), is("PHP latest", None));
    }
}
