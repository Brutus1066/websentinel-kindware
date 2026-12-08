//! The only way out to the network: fixed HTTPS hosts, no redirects, bounded
//! time, bounded size, paced and with a limited number of retries.

use std::cell::Cell;
use std::io::Read;
use std::time::Duration;

use jiff::Timestamp;

use crate::clock::Clock;
use crate::sources::github;

const ALLOWED: [&str; 9] = [
    "https://services.nvd.nist.gov/",
    "https://www.cisa.gov/",
    "https://cveawg.mitre.org/",
    "https://httpd.apache.org/",
    "https://nginx.org/",
    "https://www.php.net/",
    "https://endoflife.date/",
    "https://api.first.org/",
    "https://api.osv.dev/",
];
const MAX_BODY: u64 = 48 * 1024 * 1024;
const ATTEMPTS: u32 = 4;
const MAX_WAIT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FetchError {
    #[error("the source is limiting requests")]
    RateLimited { retry_after: Option<Duration> },
    #[error("the source refused access: {0}")]
    Unauthorized(String),
    #[error("the source is unavailable: {0}")]
    Unavailable(String),
    #[error("unexpected response: {0}")]
    Malformed(String),
    #[error("blocked request to a host that is not allowed")]
    Blocked,
}

impl FetchError {
    /// Stored as the source's health.
    pub fn category(&self) -> &'static str {
        match self {
            Self::RateLimited { .. } => "rate_limited",
            Self::Unauthorized(_) => "unauthorized",
            Self::Unavailable(_) => "unavailable",
            Self::Malformed(_) | Self::Blocked => "malformed",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Response {
    pub status: u16,
    pub etag: Option<String>,
    pub retry_after: Option<Duration>,
    pub body: Vec<u8>,
}

pub trait Transport {
    /// A GET request, or a POST of JSON when there is a body.
    fn send(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<&str>,
    ) -> Result<Response, FetchError>;
}

/// On GitHub only a repository's advisory list may be asked for.
fn is_allowed(url: &str) -> bool {
    if let Some(rest) = url.strip_prefix("https://api.github.com/repos/") {
        let path = rest.split('?').next().unwrap_or("");
        return path
            .strip_suffix("/security-advisories")
            .is_some_and(github::is_repository);
    }
    ALLOWED.iter().any(|prefix| url.starts_with(prefix))
}

pub struct HttpsTransport {
    agent: ureq::Agent,
}

impl Default for HttpsTransport {
    fn default() -> Self {
        let config = ureq::Agent::config_builder()
            .https_only(true)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_connect(Some(Duration::from_secs(20)))
            .timeout_global(Some(Duration::from_secs(120)))
            .user_agent(concat!("websentinel/", env!("CARGO_PKG_VERSION")))
            .build();
        Self {
            agent: config.into(),
        }
    }
}

impl Transport for HttpsTransport {
    fn send(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<&str>,
    ) -> Result<Response, FetchError> {
        if !is_allowed(url) {
            return Err(FetchError::Blocked);
        }
        let response = match body {
            Some(body) => self
                .agent
                .post(url)
                .header("Content-Type", "application/json")
                .send(body),
            None => {
                let mut request = self.agent.get(url);
                for (name, value) in headers {
                    request = request.header(*name, *value);
                }
                request.call()
            }
        }
        .map_err(|e| FetchError::Unavailable(e.to_string()))?;
        let header = |name: &str| {
            let value = response.headers().get(name)?.to_str().ok()?;
            Some(value.to_string())
        };
        let status = response.status().as_u16();
        let etag = header("etag").filter(|tag| tag.len() <= 256);
        let retry_after = header("retry-after")
            .and_then(|v| v.trim().parse().ok())
            .map(Duration::from_secs)
            .or_else(|| {
                // GitHub gives the time instead, as seconds since 1970.
                let reset: i64 = header("x-ratelimit-reset")?.parse().ok()?;
                let wait = reset.checked_sub(Timestamp::now().as_second())?;
                let is_used_up = header("x-ratelimit-remaining").as_deref() == Some("0");
                let wait = u64::try_from(wait).ok().filter(|_| is_used_up)?;
                Some(Duration::from_secs(wait + 1))
            });

        // The reader yields decompressed bytes, so this also stops zip bombs.
        let mut body = Vec::new();
        if status == 304 {
            // Some servers label the missing body as compressed.
            return Ok(Response {
                status,
                etag,
                retry_after,
                body,
            });
        }
        response
            .into_body()
            .into_reader()
            .take(MAX_BODY + 1)
            .read_to_end(&mut body)
            .map_err(|e| FetchError::Unavailable(e.to_string()))?;
        if body.len() as u64 > MAX_BODY {
            return Err(FetchError::Malformed("the response is too large".into()));
        }
        Ok(Response {
            status,
            etag,
            retry_after,
            body,
        })
    }
}

/// Adds pacing and retries to a transport.
pub struct Fetcher<'a> {
    transport: &'a dyn Transport,
    clock: &'a dyn Clock,
    gap: Duration,
    last: Cell<Option<Timestamp>>,
}

impl<'a> Fetcher<'a> {
    pub fn new(transport: &'a dyn Transport, clock: &'a dyn Clock, gap: Duration) -> Self {
        Self {
            transport,
            clock,
            gap,
            last: Cell::new(None),
        }
    }

    /// Returns only 200 and 304 responses.
    pub fn get(&self, url: &str, headers: &[(&str, &str)]) -> Result<Response, FetchError> {
        self.send(url, headers, None)
    }

    pub fn post(&self, url: &str, body: &str) -> Result<Response, FetchError> {
        self.send(url, &[], Some(body))
    }

    fn send(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<&str>,
    ) -> Result<Response, FetchError> {
        let mut attempt = 1;
        loop {
            self.pace();
            let result = self.transport.send(url, headers, body).and_then(check);
            self.last.set(Some(self.clock.now()));

            let backoff = Duration::from_secs(5 << attempt);
            let wait = match &result {
                Err(FetchError::RateLimited { retry_after }) => retry_after.unwrap_or(backoff),
                Err(FetchError::Unavailable(_)) => backoff,
                _ => return result,
            };
            // A long wait is left to the next sync instead of blocking here.
            if attempt == ATTEMPTS || wait > MAX_WAIT {
                return result;
            }
            self.clock.sleep(wait);
            attempt += 1;
        }
    }

    fn pace(&self) {
        if let Some(last) = self.last.get() {
            let elapsed = self.clock.now().duration_since(last).unsigned_abs();
            if let Some(rest) = self.gap.checked_sub(elapsed) {
                self.clock.sleep(rest);
            }
        }
    }
}

fn check(response: Response) -> Result<Response, FetchError> {
    match response.status {
        200 | 304 => Ok(response),
        401 => Err(FetchError::Unauthorized("HTTP 401".into())),
        // NVD answers 403 when its request limit is reached.
        403 | 429 => Err(FetchError::RateLimited {
            retry_after: response.retry_after,
        }),
        status @ (408 | 500..=599) => Err(FetchError::Unavailable(format!("HTTP {status}"))),
        status => Err(FetchError::Malformed(format!("HTTP {status}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_other_hosts_without_connecting() {
        let transport = HttpsTransport::default();
        for url in [
            "https://example.com/",
            "http://www.cisa.gov/",
            "https://www.cisa.gov.example.com/",
            "https://127.0.0.1/",
        ] {
            assert_eq!(
                transport.send(url, &[], None).unwrap_err(),
                FetchError::Blocked
            );
        }
    }
}
