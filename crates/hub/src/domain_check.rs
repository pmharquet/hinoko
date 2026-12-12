//! What checking a domain does: DNS (A and AAAA), an HTTPS request, and the
//! TLS certificate the server presents. Every step has a timeout, so a check
//! always ends; what went wrong is a `DomainProblem`, never an error.

use std::{
    net::IpAddr,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

use chrono::{DateTime, Utc};
use hinoko_protocol::{CertificateInfo, DomainCheck, DomainProblem, DomainStatus, HttpsCheck};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, lookup_host},
    time::timeout,
};
use tokio_rustls::TlsConnector;

/// A certificate expiring within this many days needs attention.
pub const EXPIRY_WARNING_DAYS: i64 = 14;
const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const TLS_TIMEOUT: Duration = Duration::from_secs(8);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(8);
/// Addresses tried, in the order DNS gave them, before giving up on connecting.
const MAX_ADDRESSES: usize = 3;
/// Longest error text kept from the TLS library.
const MAX_ERROR: usize = 200;

/// Names that only exist inside a network: a hub cannot check them for anyone.
const INTERNAL: [&str; 10] = [
    "localhost",
    "local",
    "localdomain",
    "internal",
    "intranet",
    "lan",
    "home",
    "home.arpa",
    "invalid",
    "arpa",
];

/// A domain name as stored: lowercase, at least two labels, letters, digits and
/// hyphens only (punycode for international names). No scheme, port, path,
/// address or name that only exists inside a network.
pub fn normalize_hostname(input: &str) -> Option<String> {
    let host = input.trim().to_ascii_lowercase();
    if host.len() > 253 {
        return None;
    }
    let labels: Vec<&str> = host.split('.').collect();
    let label_ok = |l: &&str| {
        (1..=63).contains(&l.len())
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    if labels.len() < 2 || !labels.iter().all(label_ok) {
        return None;
    }
    // `10.0.0.1` has digits only in its last label: it is an address.
    let tld = labels.last()?;
    if tld.len() < 2 || tld.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let internal = INTERNAL
        .iter()
        .any(|s| host == *s || host.ends_with(&format!(".{s}")));
    (!internal).then_some(host)
}

/// Checks `hostname`; `server_addresses` are those of the project's server.
pub async fn check(hostname: &str, server_addresses: &[IpAddr]) -> DomainCheck {
    let checked_at = Utc::now();
    let (addresses, dns_error) = resolve(hostname).await;
    let points_to_server = (!addresses.is_empty() && !server_addresses.is_empty())
        .then(|| addresses.iter().any(|a| server_addresses.contains(a)));
    let (https, certificate) = if addresses.is_empty() {
        (None, None)
    } else {
        let (https, certificate) = probe(hostname, &addresses).await;
        (Some(https), certificate)
    };
    DomainCheck {
        checked_at,
        addresses: addresses.iter().map(ToString::to_string).collect(),
        points_to_server,
        dns_error,
        https,
        certificate,
    }
}

/// How a check's findings add up: the status and everything that is wrong.
pub fn evaluate(
    check: Option<&DomainCheck>,
    now: DateTime<Utc>,
) -> (DomainStatus, Vec<DomainProblem>) {
    let Some(check) = check else {
        return (DomainStatus::Pending, Vec::new());
    };
    let mut down = Vec::new();
    let mut attention = Vec::new();
    down.extend(check.dns_error);
    if let Some(https) = &check.https {
        down.extend(https.error);
        if https.status.is_some_and(|s| s >= 500) {
            down.push(DomainProblem::ServerError);
        }
    }
    if let Some(cert) = &check.certificate {
        if !cert.valid {
            down.push(DomainProblem::CertInvalid);
        } else if cert.not_after - now < chrono::Duration::days(EXPIRY_WARNING_DAYS) {
            attention.push(DomainProblem::CertExpiring);
        }
    }
    if check.points_to_server == Some(false) {
        attention.push(DomainProblem::NotPointingToServer);
    }
    let status = if !down.is_empty() {
        DomainStatus::Down
    } else if !attention.is_empty() {
        DomainStatus::Attention
    } else {
        DomainStatus::Ok
    };
    down.extend(attention);
    (status, down)
}

// ------------------------------------------------------------------- DNS

async fn resolve(hostname: &str) -> (Vec<IpAddr>, Option<DomainProblem>) {
    match timeout(DNS_TIMEOUT, lookup_host((hostname, 443))).await {
        Err(_) => (Vec::new(), Some(DomainProblem::DnsTimeout)),
        Ok(Err(err)) => (Vec::new(), Some(dns_problem(&err.to_string()))),
        Ok(Ok(found)) => {
            let mut addresses: Vec<IpAddr> = Vec::new();
            for addr in found.map(|a| a.ip()) {
                if !addresses.contains(&addr) {
                    addresses.push(addr);
                }
            }
            let problem = addresses.is_empty().then_some(DomainProblem::DnsNotFound);
            (addresses, problem)
        }
    }
}

/// The resolver only says it failed, in the system's words: tell "no such name" from the rest.
fn dns_problem(message: &str) -> DomainProblem {
    let message = message.to_ascii_lowercase();
    let missing = [
        "not known",
        "no address",
        "does not resolve",
        "no such host",
        "not found",
        "nodename nor servname",
        "non-recoverable",
    ];
    if missing.iter().any(|m| message.contains(m)) {
        DomainProblem::DnsNotFound
    } else {
        DomainProblem::DnsFailed
    }
}

// ------------------------------------------------------------ HTTPS and TLS

/// Connects to the first address that answers, then asks `GET /`.
async fn probe(hostname: &str, addresses: &[IpAddr]) -> (HttpsCheck, Option<CertificateInfo>) {
    let mut problem = DomainProblem::ConnectFailed;
    for addr in addresses.iter().take(MAX_ADDRESSES) {
        let started = Instant::now();
        let stream = match timeout(CONNECT_TIMEOUT, TcpStream::connect((*addr, 443))).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(_)) => {
                problem = DomainProblem::ConnectFailed;
                continue;
            }
            Err(_) => {
                problem = DomainProblem::ConnectTimeout;
                continue;
            }
        };
        let (outcome, certificate) = talk(hostname, stream, started).await;
        let https = match outcome {
            Ok((status, latency)) => HttpsCheck {
                status: Some(status),
                error: None,
                latency_ms: Some(latency),
            },
            Err(error) => HttpsCheck {
                status: None,
                error: Some(error),
                latency_ms: None,
            },
        };
        return (https, certificate);
    }
    (
        HttpsCheck {
            status: None,
            error: Some(problem),
            latency_ms: None,
        },
        None,
    )
}

/// The TLS handshake and the request over a connected socket: the status and
/// how long it took, or what failed; and the certificate seen, whatever happened after.
async fn talk(
    hostname: &str,
    stream: TcpStream,
    started: Instant,
) -> (Result<(u16, u32), DomainProblem>, Option<CertificateInfo>) {
    let recorder = Arc::new(Recorder::new());
    let outcome = async {
        let name = ServerName::try_from(hostname.to_string())
            .map_err(|_| DomainProblem::TlsFailed)?;
        let connector = TlsConnector::from(Arc::new(client_config(recorder.clone())));
        let mut tls = match timeout(TLS_TIMEOUT, connector.connect(name, stream)).await {
            Err(_) => return Err(DomainProblem::ConnectTimeout),
            Ok(Err(_)) => return Err(DomainProblem::TlsFailed),
            Ok(Ok(tls)) => tls,
        };
        let request = format!(
            "GET / HTTP/1.1\r\nHost: {hostname}\r\nUser-Agent: hinoko-domain-check\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );
        let read = async {
            tls.write_all(request.as_bytes()).await?;
            let mut buf = Vec::with_capacity(256);
            let mut chunk = [0u8; 256];
            // Only the status line matters.
            while !buf.contains(&b'\n') && buf.len() < 1024 {
                match tls.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    // A server closing without a TLS goodbye, after it answered.
                    Err(_) if !buf.is_empty() => break,
                    Err(err) => return Err(err),
                }
            }
            Ok(buf)
        };
        match timeout(REQUEST_TIMEOUT, read).await {
            Err(_) => Err(DomainProblem::RequestTimeout),
            Ok(Err(_)) => Err(DomainProblem::RequestFailed),
            Ok(Ok(buf)) => {
                let latency = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
                parse_status(&buf)
                    .map(|status| (status, latency))
                    .ok_or(DomainProblem::RequestFailed)
            }
        }
    }
    .await;
    (outcome, recorder.certificate(Utc::now()))
}

/// The code of an HTTP status line (`HTTP/1.1 200 OK`).
fn parse_status(buf: &[u8]) -> Option<u16> {
    let line = std::str::from_utf8(buf.split(|b| *b == b'\n').next()?).ok()?;
    let mut parts = line.split_whitespace();
    parts.next().filter(|v| v.starts_with("HTTP/"))?;
    parts
        .next()?
        .parse()
        .ok()
        .filter(|c| (100..600).contains(c))
}

/// The `ring` crypto: `aws-lc-rs`, which rustls prefers, needs a C toolchain.
#[allow(deprecated)] // only its lack of post-quantum key exchange, which a status probe does not need
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn roots() -> Arc<RootCertStore> {
    static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    ROOTS
        .get_or_init(|| {
            Arc::new(RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            })
        })
        .clone()
}

/// A client that completes the handshake with any certificate, to be able to
/// describe a bad one: `Recorder` says what the real verification found.
fn client_config(recorder: Arc<Recorder>) -> ClientConfig {
    let provider = provider();
    ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("ring supports the default protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(recorder)
        .with_no_client_auth()
}

/// Verifies the certificate like a browser would, remembers the certificate
/// and the verdict, and lets the connection go on either way. Nothing secret
/// is sent over it: only `GET /`.
#[derive(Debug)]
struct Recorder {
    inner: Arc<WebPkiServerVerifier>,
    seen: Mutex<Option<(Vec<u8>, Option<String>)>>,
}

impl Recorder {
    fn new() -> Self {
        let provider = provider();
        let inner = WebPkiServerVerifier::builder_with_provider(roots(), provider)
            .build()
            .expect("the bundled roots are not empty");
        Self {
            inner,
            seen: Mutex::new(None),
        }
    }

    /// The certificate presented, if the handshake got that far.
    fn certificate(&self, now: DateTime<Utc>) -> Option<CertificateInfo> {
        let seen = self.seen.lock().expect("seen lock poisoned");
        let (der, error) = seen.as_ref()?;
        certificate_info(der, error.clone(), now)
    }
}

impl ServerCertVerifier for Recorder {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let verdict = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        );
        let error = verdict.err().map(|e| {
            let mut text = e.to_string();
            text.truncate(MAX_ERROR);
            text
        });
        *self.seen.lock().expect("seen lock poisoned") = Some((end_entity.to_vec(), error));
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Reads the issuer and validity out of a DER certificate. `verdict` is what
/// the verification said (none when it passed); a certificate that is past its
/// date is also invalid.
fn certificate_info(
    der: &[u8],
    verdict: Option<String>,
    now: DateTime<Utc>,
) -> Option<CertificateInfo> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    let issuer = cert.issuer();
    let name = issuer
        .iter_organization()
        .chain(issuer.iter_common_name())
        .find_map(|attr| attr.as_str().ok())
        .map_or_else(|| issuer.to_string(), str::to_string);
    let validity = cert.validity();
    let not_before = DateTime::from_timestamp(validity.not_before.timestamp(), 0)?;
    let not_after = DateTime::from_timestamp(validity.not_after.timestamp(), 0)?;
    let expired = now < not_before || now > not_after;
    let error = verdict.or_else(|| expired.then(|| "certificate expired or not yet valid".into()));
    Some(CertificateInfo {
        issuer: name,
        not_before,
        not_after,
        valid: error.is_none(),
        error,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(day: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000 + day * 86_400, 0).unwrap()
    }

    fn check_with(
        cert_days_left: Option<i64>,
        tweak: impl FnOnce(&mut DomainCheck),
    ) -> DomainCheck {
        let mut check = DomainCheck {
            checked_at: at(0),
            addresses: vec!["203.0.113.5".into()],
            points_to_server: Some(true),
            dns_error: None,
            https: Some(HttpsCheck {
                status: Some(200),
                error: None,
                latency_ms: Some(80),
            }),
            certificate: cert_days_left.map(|days| CertificateInfo {
                issuer: "Let's Encrypt".into(),
                not_before: at(-60),
                not_after: at(days),
                valid: true,
                error: None,
            }),
        };
        tweak(&mut check);
        check
    }

    #[test]
    fn accepts_public_names_and_normalizes_them() {
        assert_eq!(
            normalize_hostname(" Example.COM "),
            Some("example.com".into())
        );
        assert_eq!(
            normalize_hostname("a-b.sub.example.co.uk"),
            Some("a-b.sub.example.co.uk".into())
        );
        assert_eq!(
            normalize_hostname("xn--bcher-kva.example"),
            Some("xn--bcher-kva.example".into())
        );
    }

    #[test]
    fn rejects_everything_but_a_public_hostname() {
        for bad in [
            "",
            "example",
            "https://example.com",
            "example.com/path",
            "example.com:8080",
            "example.com.",
            "*.example.com",
            "exa mple.com",
            "-a.example.com",
            "a-.example.com",
            "a..example.com",
            "bücher.example",
            "192.168.0.1",
            "1.1.1.1",
            "[::1]",
            "localhost",
            "app.localhost",
            "printer.local",
            "db.internal",
            "router.lan",
            "nas.home.arpa",
            "1.0.0.127.in-addr.arpa",
        ] {
            assert_eq!(normalize_hostname(bad), None, "{bad}");
        }
        assert_eq!(normalize_hostname(&format!("{}.com", "a".repeat(64))), None);
        assert_eq!(
            normalize_hostname(&format!("{}.com", "a.".repeat(130))),
            None
        );
    }

    #[test]
    fn an_unchecked_domain_is_pending() {
        assert_eq!(evaluate(None, at(0)), (DomainStatus::Pending, vec![]));
    }

    #[test]
    fn a_healthy_domain_is_ok() {
        let check = check_with(Some(80), |_| {});
        assert_eq!(evaluate(Some(&check), at(0)), (DomainStatus::Ok, vec![]));
    }

    #[test]
    fn a_certificate_expiring_within_14_days_needs_attention() {
        let soon = check_with(Some(13), |_| {});
        assert_eq!(
            evaluate(Some(&soon), at(0)),
            (DomainStatus::Attention, vec![DomainProblem::CertExpiring])
        );
        let later = check_with(Some(15), |_| {});
        assert_eq!(evaluate(Some(&later), at(0)).0, DomainStatus::Ok);
    }

    #[test]
    fn a_name_pointing_elsewhere_needs_attention() {
        let check = check_with(Some(80), |c| c.points_to_server = Some(false));
        assert_eq!(
            evaluate(Some(&check), at(0)),
            (
                DomainStatus::Attention,
                vec![DomainProblem::NotPointingToServer]
            )
        );
        // Unknown server addresses are not a problem.
        let unknown = check_with(Some(80), |c| c.points_to_server = None);
        assert_eq!(evaluate(Some(&unknown), at(0)).0, DomainStatus::Ok);
    }

    #[test]
    fn unreachable_means_down_with_the_reason() {
        let no_dns = check_with(None, |c| {
            c.addresses.clear();
            c.points_to_server = None;
            c.dns_error = Some(DomainProblem::DnsNotFound);
            c.https = None;
        });
        assert_eq!(
            evaluate(Some(&no_dns), at(0)),
            (DomainStatus::Down, vec![DomainProblem::DnsNotFound])
        );
        let refused = check_with(None, |c| {
            c.https = Some(HttpsCheck {
                status: None,
                error: Some(DomainProblem::ConnectFailed),
                latency_ms: None,
            });
        });
        assert_eq!(
            evaluate(Some(&refused), at(0)),
            (DomainStatus::Down, vec![DomainProblem::ConnectFailed])
        );
        let broken = check_with(Some(80), |c| c.https.as_mut().unwrap().status = Some(502));
        assert_eq!(
            evaluate(Some(&broken), at(0)),
            (DomainStatus::Down, vec![DomainProblem::ServerError])
        );
        // A 404 or a redirect is an answer.
        for status in [301, 403, 404] {
            let answered = check_with(Some(80), |c| {
                c.https.as_mut().unwrap().status = Some(status)
            });
            assert_eq!(evaluate(Some(&answered), at(0)).0, DomainStatus::Ok);
        }
    }

    #[test]
    fn an_invalid_certificate_is_down_and_outranks_attention() {
        let check = check_with(Some(80), |c| {
            let cert = c.certificate.as_mut().unwrap();
            cert.valid = false;
            cert.error = Some("invalid peer certificate: Expired".into());
            c.points_to_server = Some(false);
        });
        assert_eq!(
            evaluate(Some(&check), at(0)),
            (
                DomainStatus::Down,
                vec![
                    DomainProblem::CertInvalid,
                    DomainProblem::NotPointingToServer
                ]
            )
        );
    }

    #[test]
    fn reads_the_status_line() {
        assert_eq!(parse_status(b"HTTP/1.1 200 OK\r\nServer: x\r\n"), Some(200));
        assert_eq!(parse_status(b"HTTP/2 404\r\n"), Some(404));
        assert_eq!(
            parse_status(b"HTTP/1.0 503 Service Unavailable\n"),
            Some(503)
        );
        assert_eq!(parse_status(b"SSH-2.0-OpenSSH\r\n"), None);
        assert_eq!(parse_status(b"HTTP/1.1 abc\r\n"), None);
        assert_eq!(parse_status(b"HTTP/1.1 99\r\n"), None);
        assert_eq!(parse_status(b""), None);
    }

    #[test]
    fn tells_a_missing_name_from_a_failing_resolver() {
        assert_eq!(
            dns_problem("failed to lookup address information: Name or service not known"),
            DomainProblem::DnsNotFound
        );
        assert_eq!(
            dns_problem(
                "failed to lookup address information: Temporary failure in name resolution"
            ),
            DomainProblem::DnsFailed
        );
    }

    /// Made for this test: issuer `O=Hinoko Test CA`, valid from 2026-12-12 to 2126-11-18.
    const CERT: &str = "MIIBozCCAUqgAwIBAgIBATAKBggqhkjOPQQDAjAwMRcwFQYDVQQKDA5IaW5va28gVGVzdCBDQTEVMBMGA1UEAwwMZXhhbXBsZS50ZXN0MCAXDTI2MTIxMjEzNDQyMVoYDzIxMjYxMTE4MTM0NDIxWjAwMRcwFQYDVQQKDA5IaW5va28gVGVzdCBDQTEVMBMGA1UEAwwMZXhhbXBsZS50ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEps5KnvVCGgKSoHal4CpGCZR7IbUvcNmO604FOzHotUGDwi/c0QKQcSzHnW8pAMDsPV4w/ZBo6DajI5rwy6u9oKNTMFEwHQYDVR0OBBYEFDHZrWjcFq0kAh8OlHKlUUh9KGzyMB8GA1UdIwQYMBaAFDHZrWjcFq0kAh8OlHKlUUh9KGzyMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDRwAwRAIgVtpxt4Ra4EQ8pVN7e3OO3Z9ej9lwON/1bKZVtnsZ1vcCICZR1J1S2sSmEHfMZU3/rC4kwrKm1KoP05axMFGF1eno";

    fn cert() -> Vec<u8> {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD
            .decode(CERT)
            .unwrap()
    }

    #[test]
    fn describes_a_certificate() {
        let now = DateTime::from_timestamp(1_800_000_000, 0).unwrap(); // 2027-01-15
        let info = certificate_info(&cert(), None, now).unwrap();
        assert_eq!(info.issuer, "Hinoko Test CA");
        assert_eq!(info.not_before.to_rfc3339(), "2026-12-12T13:44:21+00:00");
        assert_eq!(info.not_after.to_rfc3339(), "2126-11-18T13:44:21+00:00");
        assert!(info.valid && info.error.is_none());

        let rejected = certificate_info(&cert(), Some("UnknownIssuer".into()), now).unwrap();
        assert!(!rejected.valid);
        assert_eq!(rejected.error.as_deref(), Some("UnknownIssuer"));

        let too_late = DateTime::from_timestamp(5_000_000_000, 0).unwrap(); // 2128
        assert!(!certificate_info(&cert(), None, too_late).unwrap().valid);
        let too_early = DateTime::from_timestamp(1_700_000_000, 0).unwrap(); // 2023
        assert!(!certificate_info(&cert(), None, too_early).unwrap().valid);
        assert!(certificate_info(b"not a certificate", None, now).is_none());
    }
}
