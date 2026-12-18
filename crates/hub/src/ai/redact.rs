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
mod tests {
    use super::*;

    /// Lines as real programs write them, each with a secret.
    const LOGS: &str = r#"2026-12-14T10:02:11.481Z INFO  [http] GET /api/orders 200 12ms ua="Mozilla/5.0" authorization="Bearer {jwt}"
172.18.0.5 - - [14/Dec/2026:10:02:12 +0000] "POST /login HTTP/1.1" 401 32 "-" "curl/8.5.0" Authorization: Basic YWRtaW46aHVudGVyMg==
Error: connect ECONNREFUSED postgres://shop:Sup3rS3cret!@db:5432/shop
    at TCPConnectWrap.afterConnect [as oncomplete] (node:net:1595:16)
level=error msg="upstream request failed" url="https://api.stripe.com/v1/charges?key={stripe}" err="401"
Set-Cookie: session=7b1e0c94f2a84e1d9c3b; Path=/; HttpOnly; Secure
[2026-12-14 10:02:13] production.ERROR: SQLSTATE[HY000] [1045] Access denied (DB_PASSWORD=correct-horse-battery)
django.request: Cookie: csrftoken=Zx9fK2LmQ8rT; sessionid=a8f5f167f44f4964e6c998dee827110c
git clone https://x-access-token:{github}@github.com/acme/shop.git
OPENAI_API_KEY={openai}
{"level":"warn","api_key":"{google}","msg":"quota"}
docker: Error response from daemon: Get "https://registry.example.com/v2/": unauthorized: token={gitlab}
{ssh}
AWS_ACCESS_KEY_ID={aws} aws_secret_access_key = {aws-secret}"#;

    /// Keys and tokens of known forms, which secret scanning stops a push
    /// for: put together when the test runs, never written whole in a file.
    fn fakes() -> [(&'static str, String); 9] {
        [
            (
                "{stripe}",
                ["sk", "_live_", "51HxQwErTyUiOp1234567890"].concat(),
            ),
            ("{gitlab}", ["gl", "pat-", "xK8sN2mP4qR6tV9wY1zA"].concat()),
            (
                "{github}",
                ["gh", "s_", "16C7e42F292c6912E7710c838347Ae178B4a"].concat(),
            ),
            (
                "{openai}",
                ["sk", "-proj-", "Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z"].concat(),
            ),
            (
                "{google}",
                ["AI", "za", "SyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY"].concat(),
            ),
            ("{aws}", ["AK", "IA", "IOSFODNN7EXAMPLE"].concat()),
            (
                "{aws-secret}",
                ["wJalrXUtnFEMI", "/K7MDENG/bPxRfiCYEXAMPLEKEY"].concat(),
            ),
            (
                "{jwt}",
                [
                    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
                    ".eyJzdWIiOiI0MiIsInJvbGUiOiJhZG1pbiJ9",
                    ".dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
                ]
                .concat(),
            ),
            (
                "{ssh}",
                [
                    "-----BEGIN OPENSSH ",
                    "PRIVATE KEY-----\n",
                    "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n",
                    "-----END OPENSSH PRIVATE KEY-----",
                ]
                .concat(),
            ),
        ]
    }

    /// [LOGS] with those in, and every secret it holds.
    fn logs() -> (String, Vec<String>) {
        let mut logs = LOGS.to_owned();
        let mut secrets: Vec<String> = SECRETS.iter().map(|s| (*s).to_owned()).collect();
        for (placeholder, fake) in fakes() {
            logs = logs.replace(placeholder, &fake);
            // The private key by its body.
            secrets.push(fake.lines().nth(1).unwrap_or(&fake).to_owned());
        }
        (logs, secrets)
    }

    /// Parts of secrets, and secrets of no known form.
    const SECRETS: [&str; 10] = [
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        "dBjftJeZ4CVP",
        "YWRtaW46aHVudGVyMg",
        "Sup3rS3cret",
        "7b1e0c94f2a84e1d9c3b",
        "correct-horse-battery",
        "Zx9fK2LmQ8rT",
        "a8f5f167f44f4964e6c998dee827110c",
        "wJalrXUtnFEMI",
        "x-access-token",
    ];

    #[test]
    fn masks_the_secrets_of_real_looking_logs() {
        let (logs, secrets) = logs();
        let redacted = redact(&logs);
        for secret in &secrets {
            assert!(!redacted.contains(secret), "{secret} in:\n{redacted}");
        }
        // Line by line too, as container logs are kept.
        for line in logs.lines() {
            let line = redact(line);
            for secret in &secrets {
                assert!(!line.contains(secret), "{secret} in {line}");
            }
        }
        // What explains the failure stays.
        for kept in [
            "GET /api/orders 200 12ms",
            "ECONNREFUSED postgres://[redacted]@db:5432/shop",
            "at TCPConnectWrap.afterConnect",
            "Access denied",
            "https://api.stripe.com/v1/charges?key=[redacted]",
            "Authorization: Basic [redacted]",
            "authorization=\"Bearer [redacted]",
            "Set-Cookie: [redacted]",
            "SQLSTATE[HY000] [1045]",
            "[redacted private key]",
            "unauthorized",
        ] {
            assert!(redacted.contains(kept), "{kept} missing from:\n{redacted}");
        }
        assert_eq!(
            redact(&redacted),
            redacted,
            "applied again, nothing changes"
        );
    }

    /// More lines of common apps and deployment commands, each with a secret.
    #[test]
    fn masks_the_secrets_of_commands_and_connection_strings() {
        let mut leaks = Vec::new();
        for (line, secret) in [
            (
                "Error: Redis connection to redis://:Kq7vPz2wLm@cache:6379 failed",
                "Kq7vPz2wLm",
            ),
            (
                "REDIS_URL=redis://default:Kq7vPz2wLm@cache:6379/0",
                "Kq7vPz2wLm",
            ),
            (
                "psql: error: postgresql://app:p@ss/w0rd@db:5432/app: FATAL",
                "w0rd",
            ),
            ("SMTP_PASS=Hunter2Hunter2", "Hunter2Hunter2"),
            ("db_pass: Hunter2Hunter2", "Hunter2Hunter2"),
            ("\"pass\": \"Hunter2Hunter2\"", "Hunter2Hunter2"),
            (
                "$ docker login -u deploy -p Hunter2Hunter2 registry.example.com",
                "Hunter2Hunter2",
            ),
            (
                "$ docker login --username deploy --password Hunter2Hunter2 ghcr.io",
                "Hunter2Hunter2",
            ),
            (
                "$ mysqldump -u root -pHunter2Hunter2 shop > dump.sql",
                "Hunter2Hunter2",
            ),
            (
                "$ curl -fsS -u admin:Hunter2Hunter2 https://example.com/hook",
                "Hunter2Hunter2",
            ),
            (
                "$ curl --user admin:Hunter2Hunter2 https://example.com/hook",
                "Hunter2Hunter2",
            ),
            ("$ ./release.sh --token Hunter2Hunter2", "Hunter2Hunter2"),
            (
                "$ sshpass -p Hunter2Hunter2 ssh deploy@10.0.0.2",
                "Hunter2Hunter2",
            ),
            (
                "-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBGXabcDEF0123\n-----END PGP PRIVATE KEY BLOCK-----",
                "lQOYBGXabcDEF0123",
            ),
        ] {
            let redacted = redact(line);
            if redacted.contains(secret) || redact(&redacted) != redacted {
                leaks.push(redacted);
            }
        }
        // What explains a failure stays.
        for text in [
            "$ docker run -p 8080:80 -u 1000:1000 nginx",
            "Tests: 12 passed, 1 failed",
            "bypass: cache miss",
        ] {
            if redact(text) != text {
                leaks.push(redact(text));
            }
        }
        assert!(leaks.is_empty(), "{leaks:#?}");
    }

    /// Headers as Go, Java and Caddy log them (values in arrays), and schemes
    /// no list of names covers.
    #[test]
    fn masks_headers_in_array_form_and_of_any_scheme() {
        let mut leaks = Vec::new();
        for (line, secret) in [
            (
                r#"{"Authorization":["Basic dXNlcjpwYXNzd29yZA=="]}"#,
                "dXNlcjpwYXNzd29yZA",
            ),
            (r#"{"Authorization": ["Bearer abc123"]}"#, "abc123"),
            (
                r#"{"Proxy-Authorization":["Basic cHJveHk6cHc="]}"#,
                "cHJveHk6cHc",
            ),
            (
                r#"{"Authorization":["ApiKey s3cr3tvalue99", "Bot t0pS3cr3t"]}"#,
                "s3cr3tvalue99",
            ),
            (
                r#"{"Authorization":["ApiKey s3cr3tvalue99", "Bot t0pS3cr3t"]}"#,
                "t0pS3cr3t",
            ),
            (
                "map[Authorization:[Basic dXNlcjpwYXNzd29yZA==]]",
                "dXNlcjpwYXNzd29yZA",
            ),
            ("Authorization: ApiKey s3cr3tvalue99", "s3cr3tvalue99"),
            ("Authorization: Bot t0pS3cr3t", "t0pS3cr3t"),
            ("authorization=\"Hawk id=abc, mac=zzz\"", "mac=zzz"),
            (
                "Authorization: AWS4-HMAC-SHA256 Credential=ex/20261214/eu/s3/aws4_request, SignedHeaders=host, Signature=0a1b2c3d4e5f",
                "0a1b2c3d4e5f",
            ),
            (
                r#"{"Cookie":["sessionid=abc123def; csrftoken=xyz"]}"#,
                "abc123def",
            ),
            (
                r#"{"Cookie":["sessionid=abc123def; csrftoken=xyz"]}"#,
                "xyz",
            ),
            (
                r#"{"Set-Cookie":["sid=a1b2c3d4; Path=/", "pref=dark"]}"#,
                "a1b2c3d4",
            ),
            (
                r#"{"Set-Cookie":["sid=a1b2c3d4; Path=/", "pref=dark"]}"#,
                "dark",
            ),
            ("map[Cookie:[sid=a1b2c3d4]]", "a1b2c3d4"),
            (r#"{"X-Api-Key":["k3y"]}"#, "k3y"),
            (r#"{"x-auth-token":["abc"],"Host":["a"]}"#, "abc"),
            ("X-Api-Key: k3y", "k3y"),
            (
                r#"{\"Authorization\":[\"Basic dXNlcjpwYXNzd29yZA==\"]}"#,
                "dXNlcjpwYXNzd29yZA",
            ),
            (r#"{\"Cookie\":[\"sid=a1b2c3d4\"]}"#, "a1b2c3d4"),
            (
                r#"Authorization: Digest username="bob", response="0123abcd""#,
                "0123abcd",
            ),
        ] {
            let redacted = redact(line);
            if redacted.contains(secret) || redact(&redacted) != redacted {
                leaks.push(redacted);
            }
        }
        // The shape and the neighbours stay.
        assert_eq!(
            redact(
                r#"{"Authorization":["Basic dXNlcjpwYXNzd29yZA=="],"Host":["shop.example.com"]}"#
            ),
            r#"{"Authorization":["Basic [redacted]"],"Host":["shop.example.com"]}"#
        );
        assert_eq!(
            redact(r#"{"Cookie":["a=b"],"Accept":["*/*"]}"#),
            r#"{"Cookie":["[redacted]"],"Accept":["*/*"]}"#
        );
        for text in [
            "authorization failed for user admin",
            "Authorization header missing",
            r#"{"Accept":["application/json"],"User-Agent":["curl/8.5.0"]}"#,
        ] {
            if redact(text) != text {
                leaks.push(redact(text));
            }
        }
        assert!(leaks.is_empty(), "{leaks:#?}");
    }

    #[test]
    fn keeps_digests_identifiers_and_paths() {
        for text in [
            "Step 4/9 : FROM node:20-alpine@sha256:2ffec31a58e85fbcd575c544a3584f6f4d128779e6b856153a04366b8dd01bb0",
            "HEAD is now at 9fceb02d0ae598e95dc970b74767f19372d61af8 fix(api): retry the payment webhook",
            "request 3f2b8c1e-4d5a-4f6b-9c7d-8e9f0a1b2c3d failed after 30000 ms",
            "at org.springframework.beans.factory.support.AbstractAutowireCapableBeanFactory.createBean(AbstractAutowireCapableBeanFactory.java:542)",
            "npm ERR! code ELIFECYCLE",
            "token expired, signing in again",
            "Killed process 4242 (node) total-vm:2101236kB, anon-rss:1023400kB",
        ] {
            assert_eq!(redact(text), text);
        }
    }

    #[test]
    fn replaces_public_addresses_with_pseudonyms() {
        let mut names = Pseudonyms::default();
        let text = "203.0.113.7 - GET / 502; upstream 172.18.0.4:3000; from 203.0.113.7 \
                    and 2001:db8::1 via 127.0.0.1 and fd00::5 at 10:02:11, \
                    mac 02:42:ac:11:00:02, 198.51.100.23:51234";
        assert_eq!(
            names.apply(text),
            "ip-1 - GET / 502; upstream 172.18.0.4:3000; from ip-1 \
             and ip-3 via 127.0.0.1 and fd00::5 at 10:02:11, \
             mac 02:42:ac:11:00:02, ip-2:51234"
        );
        // The same address keeps its pseudonym across texts of one analysis.
        assert_eq!(names.apply("again 198.51.100.23"), "again ip-2");
        // Not an address.
        assert_eq!(names.apply("version 1.2.3.4567"), "version 1.2.3.4567");
    }
}
