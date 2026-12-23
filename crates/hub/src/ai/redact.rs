//! What never leaves the hub in an analysis: secrets found in logs, commands
//! and events are masked before they are kept (`IncidentContext`) and again
//! before they are sent. Visitor addresses may be replaced with pseudonyms.
//!
//! The rules look for secrets by their form (a JWT, a known token prefix, a
//! private key, a long random string) and by their place (an `Authorization`
//! header, a cookie, credentials in a URL, `password=…`, `?token=…`). Hex
//! strings (commit and image digests) and identifiers are kept.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::LazyLock,
};

use regex::{Captures, Regex};

/// What a secret becomes.
pub const MASK: &str = "[redacted]";

/// What a rule puts in place of a match.
enum Replace {
    /// A replacement template.
    Text(&'static str),
    /// A function of the match, for values whose shape varies.
    With(fn(&Captures<'_>) -> String),
}

/// The rules, in order: a secret's form first, then its place.
static RULES: LazyLock<Vec<(Regex, Replace)>> = LazyLock::new(|| {
    let rule = |pattern: &str, replace: &'static str| {
        (
            Regex::new(pattern).expect("a valid redaction rule"),
            Replace::Text(replace),
        )
    };
    let rule_with = |pattern: &str, replace: fn(&Captures<'_>) -> String| {
        (
            Regex::new(pattern).expect("a valid redaction rule"),
            Replace::With(replace),
        )
    };
    vec![
        // A private key, or the start of one when the log cuts it in lines.
        rule(
            r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\z)",
            "[redacted private key]",
        ),
        // A JSON Web Token.
        rule(
            r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*",
            MASK,
        ),
        // Tokens of well-known services, by their prefix.
        rule(
            r"\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}|hk_[0-9a-f]{64}|npm_[A-Za-z0-9]{36})\b",
            MASK,
        ),
        // The credentials of an AWS signature, whatever the header holds them.
        rule(r#"(?i)(\bAWS4-HMAC-SHA256\s+)[^\r\n"']+"#, "${1}[redacted]"),
        // `Authorization: Bearer …`, keeping a known scheme. The value may be
        // quoted, or an array as Go, Java and Caddy write headers.
        rule_with(
            r#"(?i)(\b(?:proxy-)?authorization\\?["']?\s*[:=]\s*)(\[(?:\[redacted\]|[^\]\r\n])*\]?|\\?"[^"\r\n]*"?|'[^'\r\n]*'?|digest[ \t]+[^\r\n]+|[^\s"',;\[\\]+(?:[ \t]+[^\s"',;\\]+)?)"#,
            |caps| format!("{}{}", &caps[1], mask_header(&caps[2], credentials)),
        ),
        rule(r"(?i)(\bbearer\s+)[A-Za-z0-9._~+/=-]{8,}", "${1}[redacted]"),
        // Every cookie of a `Cookie` or `Set-Cookie` header.
        rule_with(
            r#"(?i)(\b(?:set-)?cookie\\?["']?\s*[:=]\s*)(\[(?:\[redacted\]|[^\]\r\n])*\]?|\\?"[^"\r\n]*"?|'[^'\r\n]*'?|[^\r\n"']+)"#,
            |caps| format!("{}{}", &caps[1], mask_header(&caps[2], |_| MASK.to_owned())),
        ),
        // Credentials in a URL: `user:password@`, the user possibly empty
        // (`redis://:password@`) and the password holding a `/` or an `@`,
        // or a token as the user.
        rule(
            r#"(?i)\b([a-z][a-z0-9+.-]*://)(?:[^\s/@:]*:[^\s"'<>]*|[^\s/@:]{16,})@"#,
            "${1}[redacted]@",
        ),
        // Secrets in a query string.
        rule(
            r#"(?i)([?&;](?:access_token|refresh_token|id_token|token|api_key|apikey|key|secret|password|passwd|pwd|auth|signature|sig|client_secret|code)=)[^&\s"'#]+"#,
            "${1}[redacted]",
        ),
        // `password=…`, `"api_key": "…"`, `DB_PASSWORD: …`.
        rule(
            r#"(?i)\b([A-Za-z0-9_.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|credentials?)[A-Za-z0-9_.-]*["']?\s*[=:]\s*)("[^"]*"|'[^']*'|\[(?:\[redacted\]|[^\]\r\n])*\]?|[^\s,;&"']+)"#,
            "${1}[redacted]",
        ),
        // `SMTP_PASS=…`, `"pass": "…"`, but not `bypass:`.
        rule(
            r#"(?i)\b((?:[A-Za-z0-9_.-]*[_.-])?pass["']?\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s,;&"']+)"#,
            "${1}[redacted]",
        ),
        // A command's option: `--password …`, `--token …`, `--api-key …`.
        rule(
            r"(?i)(\s--?[A-Za-z0-9_-]*(?:password|passwd|secret|token|api[_-]?key|apikey)\s+)[^\s-]\S*",
            "${1}[redacted]",
        ),
        // `-p …` of a registry login or sshpass, `-p…` of the MySQL tools,
        // `-u user:…` of curl.
        rule(
            r"(?i)(\b(?:docker|podman|nerdctl|buildah|skopeo|helm)\b[^\n]*?\blogin\b[^\n]*?\s-p\s*)[^\s-]\S*",
            "${1}[redacted]",
        ),
        rule(
            r"(?i)(\bsshpass\b[^\n]*?\s-p\s*)[^\s-]\S*",
            "${1}[redacted]",
        ),
        rule(
            r"(\b(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)\b[^\n]*?\s-p)[^\s-]\S*",
            "${1}[redacted]",
        ),
        rule(
            r#"(?i)(\bcurl\b[^\n]*?\s(?:-u\s*|--user[\s=]+)[^\s:]+:)[^\s"']+"#,
            "${1}[redacted]",
        ),
    ]
});

/// Authentication schemes whose name tells nothing, kept before the masked
/// credentials. Any other first word may itself be the secret (`ApiKey …`).
const SCHEMES: [&str; 6] = ["basic", "bearer", "digest", "token", "negotiate", "ntlm"];

/// `value` of an `Authorization` header with its credentials masked.
fn credentials(value: &str) -> String {
    let value = value.trim();
    match value.split_once(char::is_whitespace) {
        Some((scheme, rest))
            if SCHEMES.iter().any(|s| scheme.eq_ignore_ascii_case(s))
                && !rest.trim().is_empty() =>
        {
            format!("{scheme} {MASK}")
        }
        _ if value.eq_ignore_ascii_case("aws4-hmac-sha256") => value.to_owned(),
        _ => MASK.to_owned(),
    }
}

/// A header value as written (`x`, `"x"`, `["x", "y"]`, Go's `[x y]`), with
/// each value in it masked by `mask` and its quotes and brackets kept.
fn mask_header(raw: &str, mask: fn(&str) -> String) -> String {
    static ELEMENT: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#""([^"]*)"|'([^']*)'"#).expect("a valid pattern"));
    if raw == MASK {
        return raw.to_owned();
    }
    if let Some(inner) = raw.strip_prefix('[') {
        let (inner, close) = inner
            .strip_suffix(']')
            .map_or((inner, ""), |inner| (inner, "]"));
        let masked = if ELEMENT.is_match(inner) {
            ELEMENT
                .replace_all(inner, |caps: &Captures<'_>| {
                    let quote = &caps[0][..1];
                    let value = caps
                        .get(1)
                        .or_else(|| caps.get(2))
                        .map_or("", |m| m.as_str());
                    format!("{quote}{}{quote}", mask(value))
                })
                .into_owned()
        } else {
            mask(inner)
        };
        return format!("[{masked}{close}");
    }
    // A quote may come escaped (`\"x\"`) when the log holds JSON as a string.
    for quote in ["\\\"", "\"", "'"] {
        if let Some(inner) = raw.strip_prefix(quote) {
            let (inner, close) = inner
                .strip_suffix(quote)
                .map_or((inner, ""), |inner| (inner, quote));
            return format!("{quote}{}{close}", mask(inner));
        }
    }
    mask(raw)
}

/// A run of base64 or base64url characters long enough to be a key.
static RANDOM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z0-9+/_-]{32,}={0,2}").expect("a valid pattern"));

/// `text` with its secrets masked. Applying it again changes nothing.
pub fn redact(text: &str) -> String {
    let mut text = text.to_owned();
    for (pattern, replace) in RULES.iter() {
        let changed = match replace {
            Replace::Text(template) => pattern.replace_all(&text, *template),
            Replace::With(f) => pattern.replace_all(&text, |caps: &Captures<'_>| f(caps)),
        };
        if let std::borrow::Cow::Owned(changed) = changed {
            text = changed;
        }
    }
    match RANDOM.replace_all(&text, |caps: &Captures<'_>| {
        let run = &caps[0];
        if looks_random(run) {
            MASK.to_owned()
        } else {
            run.to_owned()
        }
    }) {
        std::borrow::Cow::Owned(changed) => changed,
        std::borrow::Cow::Borrowed(_) => text,
    }
}

/// Upper and lower case letters and digits mixed: a key, not a word, a path
/// or a hex digest.
fn looks_random(run: &str) -> bool {
    run.bytes().any(|b| b.is_ascii_uppercase())
        && run.bytes().any(|b| b.is_ascii_lowercase())
        && run.bytes().filter(u8::is_ascii_digit).count() >= 2
}

static IPV4: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").expect("a valid pattern"));
/// Anything that may be an IPv6 address; it is parsed before it is replaced.
static IPV6: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?:\d{1,3}(?:\.\d{1,3}){3})?")
        .expect("a valid pattern")
});

/// The pseudonyms given so far: the same address gets the same one.
#[derive(Debug, Clone, Default)]
pub struct Pseudonyms(HashMap<IpAddr, usize>);

impl Pseudonyms {
    /// The addresses given a pseudonym, with it.
    pub fn given(&self) -> impl Iterator<Item = (IpAddr, String)> + '_ {
        self.0.iter().map(|(ip, n)| (*ip, format!("ip-{n}")))
    }

    fn of(&mut self, address: IpAddr) -> String {
        let next = self.0.len() + 1;
        format!("ip-{}", self.0.entry(address).or_insert(next))
    }

    /// `text` with its public addresses replaced; private, loopback and
    /// link-local ones, which say where a container is, are kept.
    pub fn apply(&mut self, text: &str) -> String {
        let text = IPV4.replace_all(text, |caps: &Captures<'_>| {
            match caps[0].parse::<Ipv4Addr>() {
                Ok(ip) if public_v4(ip) => self.of(IpAddr::V4(ip)),
                _ => caps[0].to_owned(),
            }
        });
        IPV6.replace_all(&text, |caps: &Captures<'_>| {
            match caps[0].parse::<Ipv6Addr>() {
                Ok(ip) if public_v6(ip) => self.of(IpAddr::V6(ip)),
                _ => caps[0].to_owned(),
            }
        })
        .into_owned()
    }
}

/// The addresses written in `text`, in order, repeats included.
pub fn addresses(text: &str) -> Vec<IpAddr> {
    let mut found: Vec<(usize, IpAddr)> = IPV4
        .find_iter(text)
        .filter_map(|m| Some((m.start(), IpAddr::V4(m.as_str().parse().ok()?))))
        .chain(
            IPV6.find_iter(text)
                .filter_map(|m| Some((m.start(), IpAddr::V6(m.as_str().parse().ok()?)))),
        )
        .collect();
    found.sort_by_key(|(at, _)| *at);
    found.into_iter().map(|(_, ip)| ip).collect()
}

fn public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        // Carrier-grade NAT, 100.64.0.0/10.
        || (a == 100 && (64..128).contains(&b)))
}

fn public_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return public_v4(v4);
    }
    let first = ip.segments()[0];
    !(ip.is_loopback()
        || ip.is_unspecified()
        // Unique local, fc00::/7, and link-local, fe80::/10.
        || (first & 0xfe00) == 0xfc00
        || (first & 0xffc0) == 0xfe80)
}

#[cfg(test)]
mod tests;
