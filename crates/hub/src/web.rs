//! The web UI: the built single-page app, served compressed and cacheable.

use std::path::Path;

use axum::{
    Router,
    extract::Request,
    http::{HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::Response,
};
use tower_http::{
    compression::CompressionLayer,
    services::{ServeDir, ServeFile},
};

/// Hashed build output: the name changes with the content, so it never goes stale.
const IMMUTABLE: &str = "public, max-age=31536000, immutable";
/// Everything else (`index.html`, which names the current hashed files): revalidated on every load.
const REVALIDATE: &str = "no-cache";

/// Serves the files of `dir`, and `index.html` for any path that is not a file (the router of the app handles it).
///
/// Only this service is compressed: the API and its streams (events, WebSockets) are not.
pub fn router(dir: &Path) -> Router {
    let files = ServeDir::new(dir).fallback(ServeFile::new(dir.join("index.html")));
    Router::new()
        .fallback_service(files)
        .layer(middleware::from_fn(cache_control))
        .layer(CompressionLayer::new())
}

async fn cache_control(request: Request, next: Next) -> Response {
    let hashed = request.uri().path().starts_with("/assets/");
    let mut response = next.run(request).await;
    if response.status() != StatusCode::OK || response.headers().contains_key(header::CACHE_CONTROL)
    {
        return response;
    }
    // A missing asset falls back to `index.html`: that must not be cached for a year.
    let is_html = response
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|v| v.as_bytes().starts_with(b"text/html"));
    let value = if hashed && !is_html {
        IMMUTABLE
    } else {
        REVALIDATE
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static(value));
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;

    /// A throwaway web directory: `index.html` and one hashed asset, both large enough to be compressed.
    fn dir() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("hinoko-web-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("assets")).unwrap();
        std::fs::write(
            dir.join("index.html"),
            "<!doctype html><p>hinoko</p>".repeat(200),
        )
        .unwrap();
        std::fs::write(
            dir.join("assets/app-abc123.js"),
            "console.log(1);".repeat(500),
        )
        .unwrap();
        dir
    }

    async fn get(app: &Router, path: &str, encoding: &str) -> Response {
        let request = Request::get(path)
            .header(header::ACCEPT_ENCODING, encoding)
            .body(Body::empty())
            .unwrap();
        app.clone().oneshot(request).await.unwrap()
    }

    fn header_of(response: &Response, name: header::HeaderName) -> Option<&str> {
        response.headers().get(name).and_then(|v| v.to_str().ok())
    }

    #[tokio::test]
    async fn compresses_and_caches() {
        let dir = dir();
        let app = router(&dir);

        let asset = get(&app, "/assets/app-abc123.js", "br, gzip").await;
        assert_eq!(asset.status(), StatusCode::OK);
        assert_eq!(header_of(&asset, header::CONTENT_ENCODING), Some("br"));
        assert_eq!(header_of(&asset, header::CACHE_CONTROL), Some(IMMUTABLE));

        let asset = get(&app, "/assets/app-abc123.js", "gzip").await;
        assert_eq!(header_of(&asset, header::CONTENT_ENCODING), Some("gzip"));

        let asset = get(&app, "/assets/app-abc123.js", "identity").await;
        assert_eq!(header_of(&asset, header::CONTENT_ENCODING), None);

        let index = get(&app, "/", "gzip").await;
        assert_eq!(header_of(&index, header::CONTENT_ENCODING), Some("gzip"));
        assert_eq!(header_of(&index, header::CACHE_CONTROL), Some(REVALIDATE));

        // An app route, and a missing asset: both answer `index.html`, which is never cached for long.
        for path in ["/projets/abc", "/assets/missing.js"] {
            let page = get(&app, path, "gzip").await;
            assert_eq!(page.status(), StatusCode::OK, "{path}");
            assert_eq!(
                header_of(&page, header::CACHE_CONTROL),
                Some(REVALIDATE),
                "{path}"
            );
        }
        std::fs::remove_dir_all(dir).ok();
    }
}
