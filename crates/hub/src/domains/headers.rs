//! Response headers of a domain: what the body of `PUT /api/domains/{id}/headers`
//! may hold. A domain's reverse proxy sets them on its app's answers, so a
//! value written here goes into a header of every visitor's response: the
//! names the proxy or the gate manage are refused, and so is anything that
//! could split a response (control characters, non-ASCII).

use axum::http::StatusCode;
use hinoko_protocol::{GATE_USER_HEADER, MAX_RESPONSE_HEADERS, ResponseHeader};

use crate::http::error::ApiError;

/// Longest header name, in bytes.
const MAX_NAME_LEN: usize = 64;
/// Longest header value, in bytes.
const MAX_VALUE_LEN: usize = 4096;
/// Longest name quoted back in an error's `detail`.
const DETAIL_LEN: usize = 64;

/// Names the proxy, the gate or the connection itself manage: setting them
/// would break the response or what hinoko says of itself.
const RESERVED: &[&str] = &[
    "server",
    "via",
    // Caddy advertises HTTP/3 itself.
    "alt-svc",
    // Cookies belong to the app (and the gate's own cookie).
    "set-cookie",
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
];

/// Why a list of headers was refused; the web names the header from `name`.
#[derive(Debug, PartialEq, Eq)]
pub struct Refused {
    pub code: &'static str,
    /// The header concerned, cut to `DETAIL_LEN` characters.
    pub name: Option<String>,
}

impl Refused {
    fn new(code: &'static str, name: &str) -> Self {
        let name = name.chars().take(DETAIL_LEN).collect::<String>();
        Self {
            code,
            name: (!name.is_empty()).then_some(name),
        }
    }
}

impl From<Refused> for ApiError {
    fn from(refused: Refused) -> Self {
        let error = ApiError::code(StatusCode::UNPROCESSABLE_ENTITY, refused.code);
        match refused.name {
            Some(name) => error.with_detail(name),
            None => error,
        }
    }
}

/// The list as it is stored: rows left blank skipped, names and values
/// trimmed, in order. The first refusal ends it.
pub fn validate(rows: &[ResponseHeader]) -> Result<Vec<ResponseHeader>, Refused> {
    let mut seen: Vec<String> = Vec::new();
    let mut headers = Vec::new();
    for row in rows {
        let name = row.name.trim();
        let value = row.value.trim();
        if name.is_empty() && value.is_empty() {
            continue;
        }
        if headers.len() == MAX_RESPONSE_HEADERS {
            return Err(Refused::new("too_many_headers", ""));
        }
        if name.is_empty() {
            return Err(Refused::new("missing_header_name", ""));
        }
        if name.len() > MAX_NAME_LEN || !name.bytes().all(is_token) {
            return Err(Refused::new("invalid_header_name", name));
        }
        let lower = name.to_ascii_lowercase();
        if RESERVED.contains(&lower.as_str()) || lower == GATE_USER_HEADER.to_ascii_lowercase() {
            return Err(Refused::new("reserved_header", name));
        }
        if seen.contains(&lower) {
            return Err(Refused::new("duplicate_header", name));
        }
        if value.is_empty()
            || value.len() > MAX_VALUE_LEN
            || !value.bytes().all(|b| (0x20..=0x7e).contains(&b))
        {
            return Err(Refused::new("invalid_header_value", name));
        }
        seen.push(lower);
        headers.push(ResponseHeader {
            name: name.to_owned(),
            value: value.to_owned(),
        });
    }
    Ok(headers)
}

/// A character of a header name (RFC 9110 `token`).
fn is_token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(name: &str, value: &str) -> ResponseHeader {
        ResponseHeader {
            name: name.into(),
            value: value.into(),
        }
    }

    fn code(rows: &[ResponseHeader]) -> (&'static str, Option<String>) {
        let refused = validate(rows).unwrap_err();
        (refused.code, refused.name)
    }

    #[test]
    fn keeps_the_order_and_trims_and_skips_blank_rows() {
        let rows = [
            row(" X-Frame-Options ", " DENY "),
            row("", "  "),
            row(
                "Content-Security-Policy",
                "default-src 'self'; img-src data:",
            ),
            row("Report-To", r#"{"group":"a","max_age":10}"#),
        ];
        let headers = validate(&rows).unwrap();
        assert_eq!(
            headers,
            [
                row("X-Frame-Options", "DENY"),
                row(
                    "Content-Security-Policy",
                    "default-src 'self'; img-src data:"
                ),
                row("Report-To", r#"{"group":"a","max_age":10}"#),
            ]
        );
        assert_eq!(validate(&[]).unwrap(), []);
    }

    #[test]
    fn refuses_a_value_without_a_name_and_a_name_without_a_value() {
        assert_eq!(code(&[row("", "x")]), ("missing_header_name", None));
        assert_eq!(
            code(&[row("X-A", " ")]),
            ("invalid_header_value", Some("X-A".into()))
        );
    }

    #[test]
    fn refuses_names_that_are_not_tokens() {
        for name in ["X A", "X:A", "X-é", "X\r\nA", "a/b", "(x)", "x{y}"] {
            assert_eq!(code(&[row(name, "v")]).0, "invalid_header_name", "{name:?}");
        }
        assert_eq!(code(&[row(&"a".repeat(65), "v")]).0, "invalid_header_name");
        validate(&[row(&"a".repeat(64), "v")]).unwrap();
        validate(&[row("X_a.b~c-1", "v")]).unwrap();
    }

    #[test]
    fn refuses_reserved_names_in_any_case() {
        for name in [
            "Server",
            "VIA",
            "alt-svc",
            "Set-Cookie",
            "x-hinoko-user",
            "Connection",
            "Keep-Alive",
            "Proxy-Connection",
            "Proxy-Authenticate",
            "Proxy-Authorization",
            "TE",
            "Trailer",
            "Transfer-Encoding",
            "Upgrade",
            "Content-Length",
        ] {
            assert_eq!(
                code(&[row(name, "v")]),
                ("reserved_header", Some(name.into()))
            );
        }
        validate(&[row("Content-Type", "text/plain"), row("X-Hinoko", "v")]).unwrap();
    }

    #[test]
    fn refuses_duplicates_whatever_the_case() {
        assert_eq!(
            code(&[row("X-A", "1"), row("x-a", "2")]),
            ("duplicate_header", Some("x-a".into()))
        );
    }

    #[test]
    fn refuses_values_that_could_split_a_response() {
        for value in [
            "a\r\nSet-Cookie: x=1",
            "a\nb",
            "a\0b",
            "a\tb",
            "caf\u{e9}",
            "\u{7f}",
        ] {
            assert_eq!(
                code(&[row("X-A", value)]),
                ("invalid_header_value", Some("X-A".into())),
                "{value:?}"
            );
        }
        assert_eq!(
            code(&[row("X-A", &"v".repeat(4097))]).0,
            "invalid_header_value"
        );
        validate(&[row("X-A", &"v".repeat(4096))]).unwrap();
    }

    #[test]
    fn refuses_more_than_the_limit_but_not_blank_rows() {
        let many: Vec<ResponseHeader> = (0..=MAX_RESPONSE_HEADERS)
            .map(|i| row(&format!("X-{i}"), "v"))
            .collect();
        assert_eq!(code(&many).0, "too_many_headers");
        let mut full = many[..MAX_RESPONSE_HEADERS].to_vec();
        full.push(row("", ""));
        assert_eq!(validate(&full).unwrap().len(), MAX_RESPONSE_HEADERS);
    }

    #[test]
    fn quotes_a_long_name_cut() {
        let long = "a b".repeat(40);
        let (_, name) = code(&[row(&long, "v")]);
        assert_eq!(name.unwrap().chars().count(), DETAIL_LEN);
    }
}
