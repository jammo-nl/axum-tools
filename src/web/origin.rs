use std::{borrow::Cow, sync::Arc};

use axum::{
    extract::{Request, State},
    http::{header, HeaderMap, Method, StatusCode, Uri},
    middleware::Next,
    response::{IntoResponse, Response},
};

/// Settings of [`same_origin`].
#[derive(Clone, Debug)]
pub struct SameOrigin {
    except: Arc<Vec<String>>,
    origins: Arc<Vec<String>>,
    message: Cow<'static, str>,
}

impl Default for SameOrigin {
    fn default() -> Self {
        Self { except: Arc::default(), origins: Arc::default(), message: "request from another site".into() }
    }
}

impl SameOrigin {
    pub fn new() -> Self {
        Self::default()
    }

    /// Paths that start with this are not checked. Only for what uses no cookies: an API with a token, a webhook.
    /// End it with a `/`, otherwise `/apiary` also matches `/api`.
    pub fn except(mut self, prefix: impl Into<String>) -> Self {
        Arc::make_mut(&mut self.except).push(prefix.into());
        self
    }

    /// Another site that is allowed too, such as `https://www.example.com`.
    pub fn allow(mut self, origin: impl Into<String>) -> Self {
        Arc::make_mut(&mut self.origins).push(origin.into().trim_end_matches('/').to_ascii_lowercase());
        self
    }

    /// What a refused visitor gets to see (with status 403).
    pub fn message(mut self, text: impl Into<Cow<'static, str>>) -> Self {
        self.message = text.into();
        self
    }

    fn accepts(&self, method: &Method, uri: &Uri, headers: &HeaderMap) -> bool {
        if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS | Method::TRACE) || self.except.iter().any(|p| uri.path().starts_with(p.as_str())) {
            return true;
        }
        let text = |h| headers.get(h).and_then(|v| v.to_str().ok());
        let Some(from) = text(header::ORIGIN).or_else(|| text(header::REFERER)) else { return false };
        // ("null": a page without an origin, in a sandbox for example)
        let Some((scheme, rest)) = from.split_once("://") else { return false };
        let host = rest.split('/').next().unwrap_or_default();
        // (with HTTP/2 the name of the site is in the URI)
        let here = text(header::HOST).or_else(|| uri.authority().map(|a| a.as_str()));
        !host.is_empty() && (here.is_some_and(|h| h.eq_ignore_ascii_case(host)) || self.origins.contains(&format!("{scheme}://{host}").to_ascii_lowercase()))
    }
}

/// Middleware against CSRF: a request that changes something (everything except GET, HEAD, OPTIONS and TRACE) must come from
/// a page of this site. Browsers send that along (`Origin`, or else `Referer`); if both are missing, the request is refused.
///
/// So never change anything on a GET. A proxy in front must pass `Host` on unchanged.
pub async fn same_origin(State(cfg): State<SameOrigin>, req: Request, next: Next) -> Response {
    if cfg.accepts(req.method(), req.uri(), req.headers()) {
        next.run(req).await
    } else {
        (StatusCode::FORBIDDEN, cfg.message).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(cfg: &SameOrigin, path: &str, from: &[(&'static str, &str)]) -> bool {
        let mut h = HeaderMap::new();
        h.insert("host", "example.com".parse().unwrap());
        for (k, v) in from {
            h.insert(*k, v.parse().unwrap());
        }
        assert!(cfg.accepts(&Method::GET, &path.parse().unwrap(), &h));
        cfg.accepts(&Method::POST, &path.parse().unwrap(), &h)
    }

    #[test]
    fn a_change_comes_from_a_page_of_this_site() {
        let cfg = SameOrigin::new().except("/api/").allow("https://www.example.org/");
        assert!(ok(&cfg, "/x", &[("origin", "https://example.com")]));
        assert!(ok(&cfg, "/x", &[("origin", "https://Example.com")]));
        assert!(ok(&cfg, "/x", &[("referer", "https://example.com/pagina?a=b")]));
        assert!(ok(&cfg, "/x", &[("origin", "https://www.example.org")]));
        assert!(ok(&cfg, "/api/x", &[]));
        for wrong in ["https://evil.test", "null", "https://example.com.evil.test", "https://example.com:8443", "http://www.example.org", "https://", "", "https://evil.test/https://example.com"] {
            assert!(!ok(&cfg, "/x", &[("origin", wrong)]), "{wrong}");
        }
        assert!(!ok(&cfg, "/x", &[]) && !ok(&cfg, "/apiary", &[]));
        // HTTP/2
        let mut h = HeaderMap::new();
        h.insert("origin", "https://example.com".parse().unwrap());
        assert!(cfg.accepts(&Method::POST, &"https://example.com/x".parse().unwrap(), &h) && !cfg.accepts(&Method::POST, &"https://example.net/x".parse().unwrap(), &h));
        // the origin counts, not what the page itself refers to
        assert!(!ok(&cfg, "/x", &[("origin", "https://evil.test"), ("referer", "https://example.com/")]));
    }
}
