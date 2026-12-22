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
        redact(r#"{"Authorization":["Basic dXNlcjpwYXNzd29yZA=="],"Host":["shop.example.com"]}"#),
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
