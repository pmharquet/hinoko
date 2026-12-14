//! Security headers on every response of the hub.
//!
//! Project apps often live on sibling subdomains of the hub, so their pages are
//! same-site: the `SameSite=Strict` session cookie goes to a hub they frame.
//! `frame-ancestors 'none'` keeps the hub out of every frame, and the rest of
//! the policy limits what a future XSS of the UI could load or send.
//!
//! A handler that needs its own policy (the OIDC redirect page carries the
//! hash of its inline script) sets `Content-Security-Policy` itself; the layer
//! only fills in what is missing.

use std::sync::Arc;

use axum::{
    extract::Request,
    http::{HeaderName, HeaderValue, header},
    middleware::Next,
    response::Response,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};

/// The policy of the UI and the API. Styles allow inline: xterm.js and the
/// charts inject `<style>` elements. WebSockets (terminal, live updates) are
/// same-origin, which `'self'` covers in current browsers; `ws:` and `wss:`
/// are listed for those that do not.
const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
    img-src 'self' data:; font-src 'self' data:; connect-src 'self' ws: wss:; object-src 'none'; \
    base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

/// One year, without subdomains: they may serve plain HTTP.
const HSTS: &str = "max-age=31536000";

/// The policy of a page with one inline script, identified by its hash.
pub fn csp_for_inline_script(script: &str) -> String {
    let hash = STANDARD.encode(Sha256::digest(script.as_bytes()));
    CSP.replace("script-src 'self'", &format!("script-src 'sha256-{hash}'"))
}

/// The layer's headers, built once.
#[derive(Clone)]
pub struct Headers(Arc<Vec<(HeaderName, HeaderValue)>>);

impl Headers {
    /// `https` is whether the hub's public URL is `https`: HSTS is sent only
    /// then, as a browser would otherwise pin a plain-HTTP address.
    pub fn new(https: bool) -> Self {
        let mut list = vec![
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(CSP),
            ),
            (header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
            (
                header::REFERRER_POLICY,
                HeaderValue::from_static("no-referrer"),
            ),
        ];
        if https {
            list.push((
                header::STRICT_TRANSPORT_SECURITY,
                HeaderValue::from_static(HSTS),
            ));
        }
        Self(Arc::new(list))
    }
}

/// `axum::middleware::from_fn_with_state(headers, headers::apply)`.
pub async fn apply(
    axum::extract::State(headers): axum::extract::State<Headers>,
    req: Request,
    next: Next,
) -> Response {
    let mut res = next.run(req).await;
    for (name, value) in headers.0.iter() {
        if !res.headers().contains_key(name) {
            res.headers_mut().insert(name.clone(), value.clone());
        }
    }
    res
}

#[cfg(test)]
mod tests {
    use axum::{Router, body::Body, http::Request, middleware::from_fn_with_state, routing::get};
    use tower::ServiceExt;

    use super::*;

    async fn headers_of(https: bool, path: &str) -> axum::http::HeaderMap {
        let app = Router::new()
            .route("/", get(|| async { "ok" }))
            .route(
                "/own",
                get(|| async {
                    (
                        [(header::CONTENT_SECURITY_POLICY, "default-src 'none'")],
                        "x",
                    )
                }),
            )
            .layer(from_fn_with_state(Headers::new(https), apply));
        let res = app
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        res.headers().clone()
    }

    #[tokio::test]
    async fn sends_the_headers() {
        let h = headers_of(false, "/").await;
        let csp = h[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
        assert!(csp.contains("default-src 'self'"));
        assert!(csp.contains("frame-ancestors 'none'"));
        assert_eq!(h[header::X_FRAME_OPTIONS], "DENY");
        assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(h[header::REFERRER_POLICY], "no-referrer");
    }

    #[tokio::test]
    async fn hsts_only_for_https() {
        assert!(
            !headers_of(false, "/")
                .await
                .contains_key(header::STRICT_TRANSPORT_SECURITY)
        );
        assert_eq!(
            headers_of(true, "/").await[header::STRICT_TRANSPORT_SECURITY],
            "max-age=31536000"
        );
    }

    #[tokio::test]
    async fn keeps_a_policy_set_by_the_handler() {
        let h = headers_of(true, "/own").await;
        assert_eq!(h[header::CONTENT_SECURITY_POLICY], "default-src 'none'");
        assert_eq!(h[header::X_FRAME_OPTIONS], "DENY");
    }

    #[test]
    fn hashes_an_inline_script() {
        let csp = csp_for_inline_script("a()");
        assert!(csp.contains("script-src 'sha256-"));
        assert!(!csp.contains("script-src 'self'"));
        assert!(csp.contains("frame-ancestors 'none'"));
    }
}
