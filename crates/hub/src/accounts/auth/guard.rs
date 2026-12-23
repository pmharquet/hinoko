//! What a request passes before its handler: the address it comes from, its
//! session, its role and its origin.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use axum::{
    extract::{Request, State},
    http::{HeaderMap, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use hinoko_protocol::AccountRole;

use crate::{
    accounts::auth::{CurrentUser, token_from_headers, user_for_token},
    http::error::ApiError,
    state::AppState,
};

/// The TCP peer of a connection, set on each request by [`crate::http::serve`].
#[derive(Debug, Clone, Copy)]
pub struct ClientAddr(pub SocketAddr);

/// The address a request comes from: the TCP peer or, behind a trusted
/// reverse proxy (`HINOKO_TRUST_PROXY`), the last `X-Forwarded-For` entry,
/// the one the proxy appended itself. IPv6 addresses are grouped by /64, the
/// block a single host usually gets (see [`grouped`]).
pub fn client_address(trust_proxy: bool, headers: &HeaderMap, peer: Option<IpAddr>) -> IpAddr {
    client_ip(trust_proxy, headers, peer).map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), grouped)
}

/// The address a request comes from, as [`client_address`] reads it but not
/// grouped; an IPv4 address mapped in IPv6 is the IPv4 one. None when
/// neither the peer nor a trusted proxy tells it.
pub fn client_ip(trust_proxy: bool, headers: &HeaderMap, peer: Option<IpAddr>) -> Option<IpAddr> {
    let forwarded = trust_proxy
        .then(|| {
            headers
                .get_all("x-forwarded-for")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .flat_map(|v| v.split(','))
                .next_back()
        })
        .flatten()
        .and_then(|v| v.trim().parse::<IpAddr>().ok());
    forwarded.or(peer).map(|ip| ip.to_canonical())
}

/// An address as the throttles and the sign-in journal count it: an IPv6
/// one as its /64, the block a single host usually gets.
pub fn grouped(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
        v4 => v4,
    }
}

// --------------------------------------------------------------- middleware

/// Rejects requests without a valid session cookie with 401.
pub async fn require_session(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    let Some(token) = token_from_headers(req.headers(), state.secure_cookie) else {
        return ApiError::unauthorized().into_response();
    };
    match user_for_token(&state.db, token).await {
        Ok(Some(user)) => {
            req.extensions_mut().insert(user);
            next.run(req).await
        }
        Ok(None) => ApiError::unauthorized().into_response(),
        Err(err) => ApiError::from(err).into_response(),
    }
}

/// Refuses, with `403` (`admin_required`), a request of a member: behind
/// [`require_session`], on every route but the user's own account. Default
/// deny: a route a member may use is left out of this layer on purpose.
pub async fn require_admin(req: Request, next: Next) -> Response {
    match req.extensions().get::<CurrentUser>() {
        Some(user) if user.role == AccountRole::Admin => next.run(req).await,
        Some(_) => ApiError::code(StatusCode::FORBIDDEN, "admin_required").into_response(),
        None => ApiError::unauthorized().into_response(),
    }
}

/// The host (and port) a request was sent to: as the reverse proxy received
/// it (`X-Forwarded-Host`, with `HINOKO_TRUST_PROXY`), else its `Host`.
pub fn request_host(headers: &HeaderMap, trust_proxy: bool) -> Option<&str> {
    let value = |name| headers.get(name).and_then(|v| v.to_str().ok());
    trust_proxy
        .then(|| value(header::HeaderName::from_static("x-forwarded-host")))
        .flatten()
        // The first host when proxies added theirs.
        .map(|h| h.split(',').next().unwrap_or_default())
        .or_else(|| value(header::HOST))
}

/// Whether a WebSocket upgrade comes from a page of this hub: the `Origin` a
/// browser sends must name the host the request was sent to (see
/// [`request_host`]).
pub fn same_origin(headers: &HeaderMap, trust_proxy: bool) -> bool {
    headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|origin| names_request_host(origin, headers, trust_proxy))
}

/// Whether `origin` (`scheme://host[:port]`) names the host the request was
/// sent to (see [`request_host`]).
fn names_request_host(origin: &str, headers: &HeaderMap, trust_proxy: bool) -> bool {
    let Some((scheme, origin)) = origin.split_once("://") else {
        return false;
    };
    let Some(host) = request_host(headers, trust_proxy) else {
        return false;
    };
    let normalize = |authority: &str| {
        let authority = authority.trim().to_ascii_lowercase();
        let default_port = match scheme.to_ascii_lowercase().as_str() {
            "https" => ":443",
            _ => ":80",
        };
        authority
            .strip_suffix(default_port)
            .map(str::to_owned)
            .unwrap_or(authority)
    };
    !origin.is_empty() && normalize(origin) == normalize(host)
}

/// Refuses, with a bare `403`, a browser WebSocket upgrade that does not come
/// from a page of this hub (see [`same_origin`]). The session cookie is
/// `SameSite=Strict`, but a sibling host of the same site would still send it.
pub async fn require_same_origin(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    if !same_origin(req.headers(), state.trust_proxy) {
        return StatusCode::FORBIDDEN.into_response();
    }
    next.run(req).await
}

/// Whether a request that may change something comes from a page of another
/// origin: a sibling subdomain (same site, so `SameSite=Strict` lets the
/// session cookie through) or any other site.
///
/// Browsers send `Origin` with every request but `GET` and `HEAD`; it must be
/// the hub's, the host the request was sent to (see [`same_origin`]) or the
/// public URL's origin. Without it, `Sec-Fetch-Site` must be `same-origin`,
/// else the `Referer` must be a page of the hub. A request with none of them
/// comes from no web page (`curl`, a script) and is let through.
pub fn cross_origin_write(
    method: &Method,
    headers: &HeaderMap,
    trust_proxy: bool,
    public_url: Option<&url::Url>,
) -> bool {
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return false;
    }
    let is_hub = |origin: &str| {
        names_request_host(origin, headers, trust_proxy)
            || public_url
                .is_some_and(|url| origin.eq_ignore_ascii_case(&url.origin().ascii_serialization()))
    };
    let text = |name: &str| headers.get(name).map(|v| v.to_str().unwrap_or_default());
    if let Some(origin) = text(header::ORIGIN.as_str()) {
        return !is_hub(origin.trim());
    }
    if let Some(site) = text("sec-fetch-site") {
        return !site.trim().eq_ignore_ascii_case("same-origin");
    }
    if let Some(referer) = text(header::REFERER.as_str()) {
        let origin = url::Url::parse(referer.trim())
            .map(|url| url.origin().ascii_serialization())
            .unwrap_or_default();
        return !is_hub(&origin);
    }
    false
}

/// Refuses, with a bare `403`, a request of the API that may change something
/// and comes from a page of another origin (see [`cross_origin_write`]).
pub async fn refuse_cross_origin_writes(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    if cross_origin_write(
        req.method(),
        req.headers(),
        state.trust_proxy,
        state.public_url.as_ref(),
    ) {
        tracing::debug!(method = %req.method(), path = req.uri().path(), "cross-origin request refused");
        return StatusCode::FORBIDDEN.into_response();
    }
    next.run(req).await
}
