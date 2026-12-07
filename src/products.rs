//! Curated product identities. Matching is exact: a forum written in PHP is
//! not PHP, and a product that mentions nginx is not nginx.

use crate::domain::Technology::{self, ApacheHttpd, Nginx, Php};

/// Matches the vendor and product names a CVE issuer published.
pub fn from_vendor(vendor: &str, product: &str) -> Option<Technology> {
    match (normal(vendor).as_str(), normal(product).as_str()) {
        ("php" | "php group" | "the php group", "php") => Some(Php),
        (
            "apache" | "apache software foundation",
            "http server" | "apache http server" | "apache httpd" | "httpd",
        ) => Some(ApacheHttpd),
        // NGINX Plus is a separate product with its own version numbers.
        ("f5" | "nginx", "nginx" | "nginx open source" | "nginx open source subscription") => {
            Some(Nginx)
        }
        _ => None,
    }
}

/// Matches CISA's catalogue, which names some products in its own way.
pub fn from_kev(vendor: &str, product: &str) -> Option<Technology> {
    match (normal(vendor).as_str(), normal(product).as_str()) {
        ("php" | "php group", "fastcgi process manager (fpm)") => Some(Php),
        // CVE-2021-40438, an HTTP Server flaw, is listed as "Apache / Apache".
        ("apache", "apache") => Some(ApacheHttpd),
        _ => from_vendor(vendor, product),
    }
}

/// Matches a CPE 2.3 name.
pub fn from_cpe(cpe: &str) -> Option<Technology> {
    let mut parts = cpe.strip_prefix("cpe:2.3:a:")?.split(':');
    match (parts.next()?, parts.next()?) {
        ("php", "php") => Some(Php),
        ("apache", "http_server") => Some(ApacheHttpd),
        ("f5", "nginx" | "nginx_open_source") | ("nginx", "nginx") => Some(Nginx),
        _ => None,
    }
}

fn normal(name: &str) -> String {
    name.trim().to_lowercase().replace('_', " ")
}

/// How NVD is asked about a technology. Both kinds are needed: text finds
/// records NVD has not analysed, product names find terse descriptions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Query {
    Phrase(&'static str),
    Cpe(&'static str),
}

impl Query {
    /// Stable name for the saved position of this query.
    pub fn key(self) -> String {
        match self {
            Self::Phrase(p) => format!("phrase:{p}"),
            Self::Cpe(c) => format!("cpe:{c}"),
        }
    }
}

pub fn queries(technology: Technology) -> &'static [Query] {
    match technology {
        Php => &[Query::Phrase("PHP"), Query::Cpe("cpe:2.3:a:php:php")],
        ApacheHttpd => &[
            Query::Phrase("Apache HTTP Server"),
            Query::Cpe("cpe:2.3:a:apache:http_server"),
        ],
        Nginx => &[
            Query::Phrase("nginx"),
            Query::Cpe("cpe:2.3:a:f5:nginx"),
            Query::Cpe("cpe:2.3:a:f5:nginx_open_source"),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_names_seen_upstream() {
        assert_eq!(from_vendor("PHP Group", "PHP"), Some(Php));
        assert_eq!(from_vendor("php_group", "php"), Some(Php));
        assert_eq!(
            from_vendor("Apache Software Foundation", "Apache HTTP Server"),
            Some(ApacheHttpd)
        );
        assert_eq!(from_vendor("F5", "NGINX Open Source"), Some(Nginx));
        assert_eq!(from_kev("PHP", "FastCGI Process Manager (FPM)"), Some(Php));
        assert_eq!(from_kev("Apache", "Apache"), Some(ApacheHttpd));
        assert_eq!(from_cpe("cpe:2.3:a:php:php:*:*:*:*:*:*:*:*"), Some(Php));
    }

    #[test]
    fn ignores_lookalikes() {
        assert_eq!(from_vendor("phpBB", "phpBB"), None);
        assert_eq!(
            from_vendor("Apache Software Foundation", "Apache Tomcat"),
            None
        );
        assert_eq!(from_vendor("F5", "NGINX Plus"), None);
        assert_eq!(from_vendor("kubernetes", "ingress-nginx"), None);
        assert_eq!(from_kev("PHP", "PHPMailer"), None);
        assert_eq!(from_kev("Oracle", "HTTP Server"), None);
        assert_eq!(from_cpe("cpe:2.3:a:phpmyadmin:phpmyadmin:*"), None);
        assert_eq!(from_cpe("cpe:2.3:a:f5:nginx_ingress_controller:*"), None);
        assert_eq!(from_cpe("cpe:2.3:o:php:php:*"), None);
        assert_eq!(from_cpe("nonsense"), None);
    }
}
