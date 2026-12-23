//! The settings read from environment variables at startup.

use std::env;

use anyhow::{Context, bail};

/// Value of the variable `name`, or `default` when it is unset or empty: the
/// compose file passes an empty value for a setting left out of `.env`.
pub(super) fn env_or(name: &str, default: &str) -> String {
    setting(env::var(name).ok(), default)
}

fn setting(value: Option<String>, default: &str) -> String {
    value
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| default.to_owned())
}

/// Boolean environment variable: unset or empty is false.
pub(super) fn env_flag(name: &str) -> anyhow::Result<bool> {
    parse_flag(name, &env::var(name).unwrap_or_default())
}

/// Value of the boolean variable `name`, which is on unless set to false.
pub(super) fn env_switch(name: &str) -> anyhow::Result<bool> {
    parse_switch(name, &env::var(name).unwrap_or_default())
}

/// Like `parse_flag`, but empty is true.
pub(crate) fn parse_switch(name: &str, value: &str) -> anyhow::Result<bool> {
    if value.trim().is_empty() {
        return Ok(true);
    }
    parse_flag(name, value)
}

/// Value of the boolean variable `name`: empty is false.
pub(crate) fn parse_flag(name: &str, value: &str) -> anyhow::Result<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "" | "0" | "false" => Ok(false),
        "1" | "true" => Ok(true),
        other => bail!("{name} must be true or false, got {other:?}"),
    }
}

/// Whether the session cookie gets the `Secure` flag: `HINOKO_SECURE_COOKIE`
/// when set, else whether the public URL is `https`.
pub(crate) fn secure_cookie(value: &str, public_url: Option<&url::Url>) -> anyhow::Result<bool> {
    let https = public_url.is_some_and(|url| url.scheme() == "https");
    if value.trim().is_empty() {
        return Ok(https);
    }
    let secure = parse_flag("HINOKO_SECURE_COOKIE", value)?;
    if https && !secure {
        tracing::warn!(
            "HINOKO_SECURE_COOKIE=false with an https HINOKO_PUBLIC_URL: the session cookie is \
             also sent over plain HTTP; leave HINOKO_SECURE_COOKIE empty to have it follow the URL"
        );
    }
    Ok(secure)
}

/// `HINOKO_PUBLIC_URL`, the hub's public base URL: `http` or `https`, a host
/// and an optional port, nothing else. Empty is none.
pub(crate) fn parse_public_url(value: &str) -> anyhow::Result<Option<url::Url>> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    let url = url::Url::parse(value)
        .with_context(|| format!("HINOKO_PUBLIC_URL is not a valid URL: {value:?}"))?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || value.ends_with('/')
        || url.query().is_some()
        || url.fragment().is_some()
    {
        bail!(
            "HINOKO_PUBLIC_URL must be the hub's base URL, such as https://hinoko.example.com \
             (scheme, host and port only, no trailing slash), got {value:?}"
        );
    }
    Ok(Some(url))
}

#[cfg(test)]
mod tests {
    use super::{parse_public_url, parse_switch, secure_cookie, setting};

    #[test]
    fn a_switch_is_on_unless_set_to_false() {
        assert!(parse_switch("HINOKO_TERMINAL", "").unwrap());
        assert!(parse_switch("HINOKO_TERMINAL", " true ").unwrap());
        assert!(!parse_switch("HINOKO_TERMINAL", "false").unwrap());
        assert!(!parse_switch("HINOKO_TERMINAL", "0").unwrap());
        assert!(parse_switch("HINOKO_TERMINAL", "maybe").is_err());
    }

    #[test]
    fn an_empty_setting_keeps_its_default() {
        assert_eq!(setting(None, "0.0.0.0:8080"), "0.0.0.0:8080");
        assert_eq!(setting(Some(String::new()), "0.0.0.0:8080"), "0.0.0.0:8080");
        assert_eq!(setting(Some("  ".into()), "web/dist"), "web/dist");
        assert_eq!(setting(Some(" /srv/web ".into()), "web/dist"), "/srv/web");
        assert_eq!(
            setting(Some("127.0.0.1:9".into()), "0.0.0.0:8080"),
            "127.0.0.1:9"
        );
    }

    #[test]
    fn the_session_cookie_follows_an_https_public_url() {
        let https = parse_public_url("https://hinoko.example.com").unwrap();
        let http = parse_public_url("http://10.73.0.1:8080").unwrap();
        // Nothing set: on with an https public URL only.
        assert!(secure_cookie("", https.as_ref()).unwrap());
        assert!(secure_cookie(" ", https.as_ref()).unwrap());
        assert!(!secure_cookie("", http.as_ref()).unwrap());
        assert!(!secure_cookie("", None).unwrap());
        // HINOKO_SECURE_COOKIE wins when set.
        assert!(secure_cookie("true", None).unwrap());
        assert!(secure_cookie("true", http.as_ref()).unwrap());
        assert!(!secure_cookie("false", https.as_ref()).unwrap());
        assert!(secure_cookie("maybe", https.as_ref()).is_err());
    }

    #[test]
    fn reads_the_public_url() {
        assert!(parse_public_url("").unwrap().is_none());
        assert!(parse_public_url("  ").unwrap().is_none());
        let url = parse_public_url("https://hinoko.example.com")
            .unwrap()
            .unwrap();
        assert_eq!(
            url.origin().ascii_serialization(),
            "https://hinoko.example.com"
        );
        let url = parse_public_url("http://10.73.0.1:8080").unwrap().unwrap();
        assert_eq!(url.origin().ascii_serialization(), "http://10.73.0.1:8080");
        for wrong in [
            "hinoko.example.com",
            "ftp://hinoko.example.com",
            "https://hinoko.example.com/",
            "https://hinoko.example.com/hinoko",
            "https://hinoko.example.com?a=b",
            "https://user:pass@hinoko.example.com",
        ] {
            assert!(parse_public_url(wrong).is_err(), "{wrong}");
        }
    }
}
