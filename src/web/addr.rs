use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    str::FromStr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

use axum::{
    extract::{ConnectInfo, Request, State},
    http::{Extensions, HeaderMap},
    middleware::Next,
    response::Response,
};

#[derive(Debug, thiserror::Error)]
#[error("`{0}` is not an address or a network such as 10.0.0.0/8")]
pub struct ProxyError(String);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Net {
    ip: IpAddr,
    bits: u8,
}

impl Net {
    fn contains(&self, ip: IpAddr) -> bool {
        match (self.ip, ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => (u32::from(a) ^ u32::from(b)).checked_shr(32 - u32::from(self.bits)).unwrap_or(0) == 0,
            (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a) ^ u128::from(b)).checked_shr(128 - u32::from(self.bits)).unwrap_or(0) == 0,
            _ => false,
        }
    }
}

/// The proxies (web servers) in front of the app. Only what they put in `X-Forwarded-For` is believed; from anybody else
/// that header can be made up.
///
/// From a setting: `"127.0.0.1, 10.0.0.0/8".parse()`. Empty = there is no proxy in front.
#[derive(Clone, Debug)]
pub struct TrustedProxies {
    nets: Arc<[Net]>,
    warned: Arc<AtomicBool>,
}

impl TrustedProxies {
    pub fn none() -> Self {
        Self::of(Vec::new())
    }

    /// A proxy on the same machine.
    pub fn loopback() -> Self {
        Self::of(vec![Net { ip: Ipv4Addr::new(127, 0, 0, 0).into(), bits: 8 }, Net { ip: Ipv6Addr::LOCALHOST.into(), bits: 128 }])
    }

    fn of(nets: Vec<Net>) -> Self {
        Self { nets: nets.into(), warned: Arc::default() }
    }

    fn trusts(&self, ip: IpAddr) -> bool {
        self.nets.iter().any(|n| n.contains(ip))
    }

    /// Who the request is from. `peer` is the other end of the connection. Every proxy appends who connected to it, so this
    /// reads from the back to the front, until the first address that is not one of our proxies.
    pub fn client(&self, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
        let mut client = peer.to_canonical();
        let listed: Vec<&str> = headers.get_all("x-forwarded-for").iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(',')).map(str::trim).collect();
        for next in listed.iter().rev() {
            if !self.trusts(client) {
                break;
            }
            // (not an address: then we know no more than the proxy that passed it on)
            let Some(ip) = parse(next) else { break };
            client = ip;
        }
        client
    }
}

impl FromStr for TrustedProxies {
    type Err = ProxyError;

    fn from_str(s: &str) -> Result<Self, ProxyError> {
        let nets = s.split(',').map(str::trim).filter(|p| !p.is_empty()).map(|p| {
            let wrong = || ProxyError(p.to_owned());
            let (ip, bits) = p.split_once('/').map_or((p, None), |(a, b)| (a, Some(b)));
            let ip: IpAddr = ip.parse().map_err(|_| wrong())?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            let bits = bits.map_or(Ok(max), |b| b.parse().ok().filter(|b| *b <= max).ok_or_else(wrong))?;
            Ok(Net { ip, bits })
        });
        Ok(Self::of(nets.collect::<Result<_, _>>()?))
    }
}

/// An address, possibly with a port.
fn parse(s: &str) -> Option<IpAddr> {
    s.parse::<IpAddr>().ok().or_else(|| s.parse::<SocketAddr>().ok().map(|a| a.ip())).map(|ip| ip.to_canonical())
}

/// Middleware: puts the real address of the visitor in `ConnectInfo<SocketAddr>`, so everything that follows (limits, logs,
/// your handlers) works with it. The port is 0 if the address comes from a proxy. Add it as the last `.layer`, and start the
/// app with `into_make_service_with_connect_info::<SocketAddr>()`.
pub async fn client_addr(State(proxies): State<TrustedProxies>, mut req: Request, next: Next) -> Response {
    if let Some(peer) = client_ip(req.extensions()) {
        if proxies.trusts(peer) {
            let ip = proxies.client(peer, req.headers());
            if ip != peer {
                req.extensions_mut().insert(ConnectInfo(SocketAddr::new(ip, 0)));
            }
        } else if req.headers().contains_key("x-forwarded-for") && !proxies.warned.swap(true, Ordering::Relaxed) {
            tracing::warn!("X-Forwarded-For from {peer} is ignored: it is not a trusted proxy. If it is yours, add it, or all visitors count as one");
        }
    }
    next.run(req).await
}

/// The address of the visitor, as [`client_addr`] left it. `None`: the app was started without `ConnectInfo`.
pub fn client_ip(ext: &Extensions) -> Option<IpAddr> {
    ext.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip().to_canonical())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(proxies: &str, peer: &str, forwarded: &[&str]) -> String {
        let mut h = HeaderMap::new();
        for f in forwarded {
            h.append("x-forwarded-for", f.parse().unwrap());
        }
        proxies.parse::<TrustedProxies>().unwrap().client(peer.parse().unwrap(), &h).to_string()
    }

    #[test]
    fn only_a_proxy_of_ours_is_believed() {
        assert_eq!(client("127.0.0.1", "127.0.0.1", &["192.0.2.1"]), "192.0.2.1");
        assert_eq!(client("127.0.0.1", "203.0.113.9", &["192.0.2.1"]), "203.0.113.9", "not through the proxy");
        assert_eq!(client("", "127.0.0.1", &["192.0.2.1"]), "127.0.0.1");
        assert_eq!(client("127.0.0.1", "127.0.0.1", &[]), "127.0.0.1");
        assert_eq!(client("127.0.0.1", "::ffff:127.0.0.1", &["192.0.2.1"]), "192.0.2.1");
    }

    #[test]
    fn what_the_visitor_made_up_is_not_used() {
        assert_eq!(client("127.0.0.1", "127.0.0.1", &["8.8.8.8, 192.0.2.1"]), "192.0.2.1");
        assert_eq!(client("127.0.0.1", "127.0.0.1", &["8.8.8.8", "192.0.2.1"]), "192.0.2.1", "across several headers");
        assert_eq!(client("127.0.0.1", "127.0.0.1", &["127.0.0.1, 192.0.2.1"]), "192.0.2.1");
        // two proxies in a row
        assert_eq!(client("127.0.0.1, 10.0.0.0/8", "127.0.0.1", &["8.8.8.8, 192.0.2.1, 10.1.2.3"]), "192.0.2.1");
        assert_eq!(client("127.0.0.1", "127.0.0.1", &["192.0.2.1, unknown"]), "127.0.0.1");
        assert_eq!(client("127.0.0.1", "127.0.0.1", &["192.0.2.1:5555"]), "192.0.2.1");
        assert_eq!(client("::1", "::1", &["2001:db8::7"]), "2001:db8::7");
    }

    #[test]
    fn networks() {
        let p: TrustedProxies = "10.0.0.0/8, fd00::/8,192.0.2.7".parse().unwrap();
        for (ip, yes) in [("10.255.0.1", true), ("11.0.0.1", false), ("fd12::1", true), ("fe80::1", false), ("192.0.2.7", true), ("192.0.2.8", false)] {
            assert_eq!(p.trusts(ip.parse().unwrap()), yes, "{ip}");
        }
        assert!("0.0.0.0/0".parse::<TrustedProxies>().unwrap().trusts("8.8.8.8".parse().unwrap()));
        assert!(TrustedProxies::loopback().trusts("127.0.0.53".parse().unwrap()));
        for wrong in ["proxy", "10.0.0.0/33", "10.0.0.0/x", "::1/129"] {
            assert!(wrong.parse::<TrustedProxies>().is_err(), "{wrong}");
        }
    }
}
