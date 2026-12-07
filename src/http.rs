//! The only way out to the network: fixed HTTPS hosts, no redirects, bounded
//! time, bounded size, paced and with a limited number of retries.

use std::cell::Cell;
use std::io::Read;
use std::time::Duration;

use chrono::{DateTime, Utc};

use crate::clock::Clock;

const ALLOWED: [&str; 2] = ["https://services.nvd.nist.gov/", "https://www.cisa.gov/"];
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
    fn get(&self, url: &str, headers: &[(&str, &str)]) -> Result<Response, FetchError>;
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
    fn get(&self, url: &str, headers: &[(&str, &str)]) -> Result<Response, FetchError> {
        if !ALLOWED.iter().any(|prefix| url.starts_with(prefix)) {
            return Err(FetchError::Blocked);
        }
        let mut request = self.agent.get(url);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let response = request
            .call()
            .map_err(|e| FetchError::Unavailable(e.to_string()))?;
        let header = |name: &str| {
            let value = response.headers().get(name)?.to_str().ok()?;
            Some(value.to_string())
        };
        let status = response.status().as_u16();
        let etag = header("etag").filter(|tag| tag.len() <= 256);
        let retry_after = header("retry-after")
            .and_then(|v| v.trim().parse().ok())
            .map(Duration::from_secs);

        // The reader yields decompressed bytes, so this also stops zip bombs.
        let mut body = Vec::new();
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
    last: Cell<Option<DateTime<Utc>>>,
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
        let mut attempt = 1;
        loop {
            self.pace();
            let result = self.transport.get(url, headers).and_then(check);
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
            let elapsed = (self.clock.now() - last).to_std().unwrap_or_default();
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
            assert_eq!(transport.get(url, &[]).unwrap_err(), FetchError::Blocked);
        }
    }
}
