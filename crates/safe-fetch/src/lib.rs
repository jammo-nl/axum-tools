//! Fetches a URL that a user filled in. Without precautions your server would also fetch addresses that only it can
//! reach: other services on the machine, the internal network, the metadata of the cloud (SSRF).
//!
//! ```no_run
//! # async fn f() -> Result<(), safe_fetch::Error> {
//! let fetcher = safe_fetch::Fetcher::new().max_bytes(2 * 1024 * 1024).user_agent("example/1.0");
//! let answer = fetcher.get("https://example.com/feed.json").await?;
//! if answer.is_success() { /* answer.body */ }
//! # Ok(()) }
//! ```
//!
//! - Only http and https, without a password in the URL.
//! - The name is looked up first, and every address must be public. The connection goes to exactly those addresses, so a
//!   different DNS answer between checking and connecting does not help. After a redirect this happens again.
//! - The answer has a maximum size, also after decompression, and a maximum time.
//! - Proxy settings from the environment (`HTTPS_PROXY`) are not used: the proxy would look up the name then, not us.
#![forbid(unsafe_code)]

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use reqwest::{header::LOCATION, redirect::Policy, Client, Url};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("not a valid URL")]
    Url,
    #[error("only http and https are allowed")]
    Scheme,
    #[error("a user name or password in the URL is not allowed")]
    Credentials,
    #[error("host not found")]
    NotFound,
    /// The address is in an internal or reserved network.
    #[error("{0} is not a public address")]
    Internal(IpAddr),
    #[error("the answer is larger than {max} bytes")]
    TooLarge { max: usize },
    #[error("the server redirects without saying where to")]
    BadRedirect,
    #[error("the server keeps redirecting")]
    TooManyRedirects,
    #[error("not a valid header: {0}")]
    Header(String),
    /// No connection, no answer or too late. The text does not mention the URL (it can contain a key).
    #[error("{0}")]
    Request(String),
}

impl From<reqwest::Error> for Error {
    fn from(e: reqwest::Error) -> Self {
        Self::Request(e.without_url().to_string())
    }
}

#[derive(Clone, Debug)]
pub struct Answer {
    pub status: u16,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

impl Answer {
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
    pub fn is_redirect(&self) -> bool {
        (300..400).contains(&self.status)
    }
}

/// Defaults: 10 MB, 30 seconds, 5 redirects.
#[derive(Clone, Debug)]
pub struct Fetcher {
    max_bytes: usize,
    timeout: Duration,
    redirects: usize,
    user_agent: String,
    headers: Vec<(String, String)>,
    internal: bool,
}

impl Default for Fetcher {
    fn default() -> Self {
        Self { max_bytes: 10 * 1024 * 1024, timeout: Duration::from_secs(30), redirects: 5, user_agent: "safe-fetch".into(), headers: Vec::new(), internal: false }
    }
}

impl Fetcher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn max_bytes(mut self, max: usize) -> Self {
        self.max_bytes = max;
        self
    }

    /// Per request, from connecting to the last byte. (After a redirect a new request starts.)
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// How often a redirect is followed. With 0 the redirect itself is the answer ([`Answer::is_redirect`]).
    pub fn redirects(mut self, max: usize) -> Self {
        self.redirects = max;
        self
    }

    pub fn user_agent(mut self, name: impl Into<String>) -> Self {
        self.user_agent = name.into();
        self
    }

    /// A header for the URL itself, a key for example. A server we are redirected to does not get it.
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Internal addresses too. Only for tests with a server on this machine, or for URLs you choose yourself.
    pub fn allow_internal(mut self, yes: bool) -> Self {
        self.internal = yes;
        self
    }

    pub async fn get(&self, url: &str) -> Result<Answer, Error> {
        let mut url = parse(url)?;
        for hop in 0..=self.redirects {
            let mut client = Client::builder().no_proxy().redirect(Policy::none()).connect_timeout(Duration::from_secs(10)).timeout(self.timeout).user_agent(&self.user_agent);
            if !self.internal {
                let addrs = public_addrs(&url).await?;
                // (a bare ip address is not looked up)
                if let Some(host) = url.domain() {
                    client = client.resolve_to_addrs(host, &addrs);
                }
            }
            let mut req = client.build()?.get(url.clone());
            for (k, v) in self.headers.iter().filter(|_| hop == 0) {
                let name = reqwest::header::HeaderName::from_bytes(k.as_bytes()).map_err(|_| Error::Header(k.clone()))?;
                let value = reqwest::header::HeaderValue::from_str(v).map_err(|_| Error::Header(k.clone()))?;
                req = req.header(name, value);
            }
            let mut r = req.send().await?;
            if self.redirects > 0 && [301, 302, 303, 307, 308].contains(&r.status().as_u16()) {
                let to = r.headers().get(LOCATION).and_then(|l| l.to_str().ok()).and_then(|l| url.join(l).ok()).ok_or(Error::BadRedirect)?;
                url = parse(to.as_str())?;
                continue;
            }
            let content_type = r.headers().get(reqwest::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).map(str::to_owned);
            let mut body = Vec::new();
            while let Some(chunk) = r.chunk().await? {
                if body.len() + chunk.len() > self.max_bytes {
                    return Err(Error::TooLarge { max: self.max_bytes });
                }
                body.extend_from_slice(&chunk);
            }
            return Ok(Answer { status: r.status().as_u16(), content_type, body });
        }
        Err(Error::TooManyRedirects)
    }
}

/// May this URL be fetched? Looks up the name but does not connect: meant for giving feedback while it is being filled in.
/// Fetch with [`Fetcher`], because this answer can change afterwards.
pub async fn check(url: &str) -> Result<(), Error> {
    public_addrs(&parse(url)?).await.map(|_| ())
}

/// (the same reading of the URL as the request uses: two different ones are a well-known way around this check)
fn parse(url: &str) -> Result<Url, Error> {
    let url = Url::parse(url.trim()).map_err(|_| Error::Url)?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(Error::Scheme);
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(Error::Credentials);
    }
    Ok(url)
}

async fn public_addrs(url: &Url) -> Result<Vec<SocketAddr>, Error> {
    let port = url.port_or_known_default().ok_or(Error::Url)?;
    let host = url.host_str().ok_or(Error::Url)?.trim_matches(['[', ']']);
    let addrs: Vec<SocketAddr> = match host.parse::<IpAddr>() {
        Ok(ip) => vec![SocketAddr::new(ip, port)],
        Err(_) => tokio::net::lookup_host((host, port)).await.map_err(|_| Error::NotFound)?.collect(),
    };
    if addrs.is_empty() {
        return Err(Error::NotFound);
    }
    match addrs.iter().find(|a| !is_public(a.ip())) {
        Some(a) => Err(Error::Internal(a.ip())),
        None => Ok(addrs),
    }
}

/// An address on the public internet: not of this machine, an internal network or a reserved range, also not wrapped in
/// an IPv6 address (NAT64, 6to4).
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => public_v4(v),
        IpAddr::V6(v) => public_v6(v),
    }
}

fn public_v4(v: Ipv4Addr) -> bool {
    !matches!(
        v.octets(),
        [0 | 10 | 127, ..]
            | [100, 64..=127, ..]                                              // carrier-grade NAT
            | [169, 254, ..]
            | [172, 16..=31, ..]
            | [192, 168, ..]
            | [192, 0, 0 | 2, _]
            | [192, 88, 99, _]
            | [198, 18 | 19, ..]                                               // benchmarks
            | [198, 51, 100, _]                                                // documentation
            | [203, 0, 113, _]
            | [224..=255, ..]
    )
}

fn public_v6(v: Ipv6Addr) -> bool {
    if let Some(m) = v.to_ipv4_mapped() {
        return public_v4(m);
    }
    let s = v.segments();
    let v4 = |a: u16, b: u16| public_v4(Ipv4Addr::from((u32::from(a) << 16) | u32::from(b)));
    match s {
        [0x64, 0xff9b, 0, 0, 0, 0, a, b] => v4(a, b), // NAT64
        [0x2002, a, b, ..] => v4(a, b),               // 6to4
        [0x2001, 0..=0x1ff, ..] => false,             // Teredo and other protocols
        [0x2001, 0xdb8, ..] => false,                 // documentation
        // apart from these only 2000::/3 has been allocated
        [a, ..] => a & 0xe000 == 0x2000,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_ranges_are_refused() {
        for bad in [
            "127.0.0.1", "10.1.2.3", "192.168.0.10", "172.16.5.5", "172.31.0.1", "169.254.169.254", "0.0.0.0", "100.64.0.1", "224.0.0.1", "255.255.255.255", "198.18.0.1", "192.0.2.1", "::", "::1",
            "fe80::1", "fec0::1", "fd00::1", "ff02::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::127.0.0.1", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "64:ff9b:1::a00:1", "2002:7f00:1::", "2002:a00:1::1",
            "2001::1", "2001:db8::1", "100::1",
        ] {
            assert!(!is_public(bad.parse().unwrap()), "{bad}");
        }
        for good in ["8.8.8.8", "93.184.216.34", "172.32.0.1", "100.128.0.1", "2606:4700:4700::1111", "2001:4860:4860::8888", "64:ff9b::808:808"] {
            assert!(is_public(good.parse().unwrap()), "{good}");
        }
    }

    #[tokio::test]
    async fn a_url_is_checked_before_any_request() {
        for bad in [
            "http://127.0.0.1/x", "http://localhost:8080/", "https://[::1]/", "http://169.254.169.254/latest/meta-data", "ftp://example.com/", "file:///etc/passwd", "http://user:pw@8.8.8.8/",
            "example.com/no-scheme", "http://10.0.0.1:3000/", "", "http://",
            // other spellings of 127.0.0.1
            "http://2130706433/", "http://0x7f.1/", "http://127.1/", "http://0177.0.0.1/", "http://１２７.0.0.1/", "http:\\\\127.0.0.1\\", "http://8.8.8.8@127.0.0.1/", "http://127.0.0.1\t/",
        ] {
            assert!(check(bad).await.is_err(), "{bad}");
        }
        check("https://8.8.8.8:8443/path?x=1").await.unwrap();
        // (a `\\` is a `/` here, also for the request itself: this goes to 8.8.8.8)
        check("http://8.8.8.8\\@127.0.0.1/").await.unwrap();
        assert!(matches!(Fetcher::new().get("http://127.0.0.1:1/").await, Err(Error::Internal(_))));
    }
}
