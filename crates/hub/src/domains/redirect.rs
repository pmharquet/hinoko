//! Redirects of domains: what a `DomainRedirect` of a body may hold. The
//! destination goes into the `Location` header of the proxy's answer, where
//! Caddy reads placeholders: the agent escapes its braces (see its `proxy`),
//! and the hub writes it the way a URL parser does, so no space or line
//! break gets there.

use axum::http::StatusCode;
use hinoko_protocol::{DomainRedirect, MAX_REDIRECT_LEN};
use url::{Host, Url};

use crate::{
    domains::check::{normalize_hostname, wildcard_base},
    http::error::ApiError,
};

/// The redirect as it is stored: `to` an HTTPS URL to a public domain name,
/// written by the URL parser (`example.com` is `https://example.com/`).
/// Refused (`invalid_redirect`) when it is anything else: another scheme, an
/// address, a user or password, a name that only exists inside a network. A
/// destination with a query or a fragment cannot keep the path, which would
/// land after them (`redirect_query`).
pub fn validate(body: &DomainRedirect) -> Result<DomainRedirect, ApiError> {
    let invalid = || ApiError::code(StatusCode::UNPROCESSABLE_ENTITY, "invalid_redirect");
    let url = parse(&body.to).ok_or_else(invalid)?;
    if url.as_str().len() > MAX_REDIRECT_LEN {
        return Err(invalid());
    }
    if body.keep_path && (url.query().is_some() || url.fragment().is_some()) {
        return Err(ApiError::code(
            StatusCode::UNPROCESSABLE_ENTITY,
            "redirect_query",
        ));
    }
    Ok(DomainRedirect {
        to: url.into(),
        permanent: body.permanent,
        keep_path: body.keep_path,
    })
}

/// The destination typed, with `https://` in front when it names no scheme;
/// none unless it is an HTTPS URL to a public domain name, without a user.
fn parse(to: &str) -> Option<Url> {
    let to = to.trim();
    let has_scheme = to.split_once("://").is_some_and(|(scheme, _)| {
        !scheme.is_empty()
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    });
    let url = if has_scheme {
        Url::parse(to)
    } else {
        Url::parse(&format!("https://{to}"))
    }
    .ok()?;
    let Some(Host::Domain(host)) = url.host() else {
        return None;
    };
    let public = normalize_hostname(host).is_some_and(|h| h == host);
    (url.scheme() == "https" && public && url.username().is_empty() && url.password().is_none())
        .then_some(url)
}

/// Whether the redirect of the domain `hostname` sends its visitors back to
/// it, which would never end: its destination is that name on the default
/// port, or a name under it when it is a wildcard.
pub fn leads_back(redirect: &DomainRedirect, hostname: &str) -> bool {
    let Some(url) = parse(&redirect.to) else {
        return false;
    };
    let Some(host) = url.host_str() else {
        return false;
    };
    let covered = match wildcard_base(hostname) {
        Some(base) => host
            .split_once('.')
            .is_some_and(|(_, parent)| parent == base),
        None => host == hostname,
    };
    covered && url.port().is_none()
}

/// The refusal of a redirect leading back to `hostname`.
pub fn loop_refused(hostname: &str) -> ApiError {
    ApiError::code(StatusCode::UNPROCESSABLE_ENTITY, "redirect_loop").with_detail(hostname)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn redirect(to: &str, keep_path: bool) -> DomainRedirect {
        DomainRedirect {
            to: to.into(),
            permanent: true,
            keep_path,
        }
    }

    fn stored(to: &str) -> String {
        validate(&redirect(to, true)).unwrap().to
    }

    async fn code(to: &str, keep_path: bool) -> String {
        use axum::response::IntoResponse;
        let response = validate(&redirect(to, keep_path))
            .unwrap_err()
            .into_response();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        json["error"].as_str().unwrap().to_owned()
    }

    #[test]
    fn writes_a_domain_or_an_https_url_as_a_url() {
        assert_eq!(stored("example.com"), "https://example.com/");
        assert_eq!(stored(" Example.COM/New/ "), "https://example.com/New/");
        assert_eq!(
            stored("HTTPS://www.example.com"),
            "https://www.example.com/"
        );
        assert_eq!(stored("https://example.com:443/a"), "https://example.com/a");
        assert_eq!(
            stored("https://example.com:8443/a"),
            "https://example.com:8443/a"
        );
        assert_eq!(stored("bücher.example"), "https://xn--bcher-kva.example/");
        // Spaces and line breaks are encoded: nothing can split the answer.
        assert_eq!(
            stored("https://example.com/a b\r\nSet-Cookie: x"),
            "https://example.com/a%20bSet-Cookie:%20x"
        );
        let kept = validate(&DomainRedirect {
            to: "https://example.com/landing?from=old#top".into(),
            permanent: false,
            keep_path: false,
        })
        .unwrap();
        assert_eq!(kept.to, "https://example.com/landing?from=old#top");
        assert!(!kept.permanent && !kept.keep_path);
    }

    #[test]
    fn keeps_the_braces_a_query_holds_for_the_agent_to_escape() {
        // The parser encodes them in a path, not in a query: the agent
        // takes the destination literally either way.
        assert_eq!(
            stored("https://example.com/{env.HOME}"),
            "https://example.com/%7Benv.HOME%7D"
        );
        let to = validate(&redirect("https://example.com/?q={env.HOME}", false))
            .unwrap()
            .to;
        assert_eq!(to, "https://example.com/?q={env.HOME}");
    }

    #[tokio::test]
    async fn refuses_anything_but_an_https_url_to_a_public_name() {
        for to in [
            "",
            "   ",
            "http://example.com",
            "ftp://example.com",
            "javascript:alert(1)",
            "https://user:pass@example.com",
            "https://user@example.com",
            "https://203.0.113.7/",
            "203.0.113.7",
            "https://[2001:db8::1]/",
            "https://localhost/",
            "https://app.internal/",
            "https://example/",
            "https://*.example.com/",
            "https://",
        ] {
            assert_eq!(code(to, false).await, "invalid_redirect", "{to:?}");
        }
        let long = format!("https://example.com/{}", "a".repeat(MAX_REDIRECT_LEN));
        assert_eq!(code(&long, false).await, "invalid_redirect");
    }

    #[tokio::test]
    async fn refuses_a_query_or_a_fragment_where_the_path_follows() {
        assert_eq!(
            code("https://example.com/?a=1", true).await,
            "redirect_query"
        );
        assert_eq!(
            code("https://example.com/#top", true).await,
            "redirect_query"
        );
        validate(&redirect("https://example.com/?a=1", false)).unwrap();
    }

    #[test]
    fn tells_a_redirect_back_to_the_same_name() {
        let to = |to: &str| validate(&redirect(to, false)).unwrap();
        assert!(leads_back(&to("example.com"), "example.com"));
        assert!(leads_back(&to("https://example.com/new"), "example.com"));
        assert!(leads_back(&to("https://EXAMPLE.com:443/"), "example.com"));
        assert!(!leads_back(&to("https://example.com:8443/"), "example.com"));
        assert!(!leads_back(&to("www.example.com"), "example.com"));
        assert!(!leads_back(&to("example.com"), "www.example.com"));
        // A wildcard covers one label below its base.
        assert!(leads_back(&to("a.example.com"), "*.example.com"));
        assert!(!leads_back(&to("example.com"), "*.example.com"));
        assert!(!leads_back(&to("a.b.example.com"), "*.example.com"));
    }
}
