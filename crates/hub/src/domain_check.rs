//! What checking a domain does: DNS (A and AAAA), an HTTPS request, and the
//! TLS certificate the server presents. Every step has a timeout, so a check
//! always ends; what went wrong is a `DomainProblem`, never an error.

use std::{
    net::{IpAddr, Ipv4Addr},
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

use chrono::{DateTime, Utc};
use hinoko_protocol::{
    Cdn, CertificateInfo, ContainerInfo, ContainerState, DomainCheck, DomainProblem,
    DomainRefusalReason, DomainStatus, HttpsCheck, ListeningPort, OriginCheck, PortCheck,
    TransportProtocol,
};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, lookup_host},
    time::timeout,
};
use tokio_rustls::TlsConnector;
use uuid::Uuid;

use crate::cdn;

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

/// Prefix of the random name a wildcard is checked through.
const PROBE_PREFIX: &str = "hinoko-check-";
/// What Cloudflare answers when the origin closes the connection without an
/// answer ("Web server is returning an unknown error").
const CDN_EMPTY_ANSWER: u16 = 520;

/// A label of a domain name: letters, digits and inner hyphens.
fn is_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !label.starts_with('-')
        && !label.ends_with('-')
}

/// A domain name as stored: lowercase, at least two labels, letters, digits and
/// hyphens only (punycode for international names). No scheme, port, path,
/// address or name that only exists inside a network.
pub fn normalize_hostname(input: &str) -> Option<String> {
    let host = input.trim().to_ascii_lowercase();
    if host.len() > 253 {
        return None;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 || !labels.iter().all(|l| is_label(l)) {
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

/// The names of a list typed by a user: split on commas, spaces and new
/// lines, lowercase, each once, in their order.
pub fn parse_list(input: &str) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for name in input.split(|c: char| c == ',' || c.is_whitespace()) {
        let name = name.to_ascii_lowercase();
        if !name.is_empty() && !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

/// A name of a list as stored, or why it cannot be. Either a public domain
/// name (`normalize_hostname`), or a wildcard: `*` as the whole leftmost
/// label, above such a name that is not a public suffix (`*.example.com`,
/// never `*.com` nor `*.co.uk`).
pub fn validate(name: &str) -> Result<String, DomainRefusalReason> {
    let name = name.trim().to_ascii_lowercase();
    if !name.contains('*') {
        return normalize_hostname(&name).ok_or(DomainRefusalReason::Invalid);
    }
    if name == "*" {
        return Err(DomainRefusalReason::WildcardTooBroad);
    }
    let Some(base) = name.strip_prefix("*.").filter(|b| !b.contains('*')) else {
        return Err(DomainRefusalReason::WildcardMisplaced);
    };
    if name.len() > 253 {
        return Err(DomainRefusalReason::Invalid);
    }
    let Some(base) = normalize_hostname(base) else {
        // `*.com`: a top-level domain on its own.
        let top_level = is_label(base)
            && !base.bytes().all(|b| b.is_ascii_digit())
            && !INTERNAL.contains(&base);
        return Err(if top_level {
            DomainRefusalReason::WildcardTooBroad
        } else {
            DomainRefusalReason::Invalid
        });
    };
    // No registrable domain: the name is a public suffix (`co.uk`, `github.io`).
    if psl::domain(base.as_bytes()).is_none() {
        return Err(DomainRefusalReason::WildcardTooBroad);
    }
    Ok(format!("*.{base}"))
}

/// The name under a wildcard (`example.com` for `*.example.com`).
pub fn wildcard_base(hostname: &str) -> Option<&str> {
    hostname.strip_prefix("*.")
}

/// The wildcard that covers `hostname`, one label deep: `*.example.com` for
/// `a.example.com` (not for `example.com` nor `a.b.example.com`); none for a
/// wildcard.
pub fn covering_wildcard(hostname: &str) -> Option<String> {
    if wildcard_base(hostname).is_some() {
        return None;
    }
    let (_, parent) = hostname.split_once('.')?;
    Some(format!("*.{parent}"))
}

/// The name a check looks up for `hostname`: a random one right below a
/// wildcard (`hinoko-check-1a2b3c4d.example.com`), none for a plain name.
pub fn probe_name(hostname: &str) -> Option<String> {
    let base = wildcard_base(hostname)?;
    Some(format!(
        "{PROBE_PREFIX}{:08x}.{base}",
        rand::random::<u32>()
    ))
}

/// How the hub can reach a domain to check it (see `gate::reach`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reach {
    /// From outside, like any visitor.
    Public,
    /// Closed to everyone: only its addresses are looked up.
    Closed,
    /// Served inside the tunnel alone: through the hub's relay, at its tunnel
    /// address (what the tunnel's resolver answers), with a certificate of
    /// the tunnel's root (PEM).
    Tunnel { relay: Ipv4Addr, root: String },
}

/// Checks `hostname`; `server_addresses` are those of the project's server,
/// `limited` whether the domain has allowed addresses (`DomainLimits`). A
/// wildcard is checked through a random name it covers.
pub async fn check(
    hostname: &str,
    server_addresses: &[IpAddr],
    reach: Reach,
    limited: bool,
) -> DomainCheck {
    let checked_at = Utc::now();
    let probe = probe_name(hostname);
    let name = probe.as_deref().unwrap_or(hostname);
    if let Reach::Tunnel { relay, root } = &reach {
        // Its public records do not matter: devices resolve it with the hub.
        let (https, certificate) =
            probe_https(name, &[IpAddr::V4(*relay)], tunnel_roots(root)).await;
        let https = not_allowed(https, certificate.as_ref(), limited);
        return DomainCheck {
            checked_at,
            probe,
            addresses: vec![relay.to_string()],
            points_to_server: None,
            dns_error: None,
            https: Some(https),
            certificate,
            port: None,
            cdn: None,
            origin: None,
        };
    }
    let https = reach == Reach::Public;
    let (addresses, dns_error) = resolve(name).await;
    let points_to_server = (!addresses.is_empty() && !server_addresses.is_empty())
        .then(|| addresses.iter().any(|a| server_addresses.contains(a)));
    let cdn = cdn::serving(&addresses, server_addresses);
    let ((https, certificate), origin) = if addresses.is_empty() || !https {
        ((None, None), None)
    } else {
        let public = async {
            let (https, certificate) = probe_https(name, &addresses, roots()).await;
            (Some(https), certificate)
        };
        // Behind a CDN, the server itself is asked too, at the same time.
        let origin = async {
            match cdn {
                Some(_) => origin(name, server_addresses).await,
                None => None,
            }
        };
        tokio::join!(public, origin)
    };
    let (https, origin) = refusals(https, certificate.as_ref(), cdn, origin, limited);
    DomainCheck {
        checked_at,
        probe,
        addresses: addresses.iter().map(ToString::to_string).collect(),
        points_to_server,
        dns_error,
        https,
        certificate,
        port: None,
        cdn,
        origin,
    }
}

/// On a domain with allowed addresses (`limited`), a request closed without
/// an answer once the TLS handshake gave a certificate is what its proxy does
/// to any client not among them: the hub is not, which is no failure.
fn not_allowed(
    https: HttpsCheck,
    certificate: Option<&CertificateInfo>,
    limited: bool,
) -> HttpsCheck {
    if limited && certificate.is_some() && https.error == Some(DomainProblem::RequestFailed) {
        hub_not_allowed()
    } else {
        https
    }
}

/// `not_allowed` for the check of a name and, behind a CDN, of its origin.
/// The CDN answers the origin's refusal with an error of its own: on a
/// limited domain, that error is the refusal unless the origin, asked
/// directly, answered or failed its TLS. An origin the hub cannot ask (no
/// public address) or connect to (a firewall letting only the CDN in) says
/// nothing against it.
fn refusals(
    https: Option<HttpsCheck>,
    certificate: Option<&CertificateInfo>,
    cdn: Option<Cdn>,
    mut origin: Option<OriginCheck>,
    limited: bool,
) -> (Option<HttpsCheck>, Option<OriginCheck>) {
    if let Some(origin) = origin.as_mut() {
        origin.https = not_allowed(origin.https.clone(), origin.certificate.as_ref(), limited);
    }
    let origin_silent = origin.as_ref().is_none_or(|o| {
        matches!(
            o.https.error,
            Some(
                DomainProblem::HubNotAllowed
                    | DomainProblem::ConnectFailed
                    | DomainProblem::ConnectTimeout
            )
        )
    });
    let edge_refused = limited && cdn.is_some() && origin_silent;
    let https = https.map(|https| {
        if edge_refused && https.status == Some(CDN_EMPTY_ANSWER) {
            hub_not_allowed()
        } else {
            not_allowed(https, certificate, limited)
        }
    });
    (https, origin)
}

fn hub_not_allowed() -> HttpsCheck {
    HttpsCheck {
        status: None,
        error: Some(DomainProblem::HubNotAllowed),
        latency_ms: None,
    }
}

/// Behind a CDN, the check through it only meets the CDN's edge: this asks
/// the project's server itself for `GET /`, at its own public addresses
/// (`cdn::origin_addresses`, never one a DNS answer gave), with the name as
/// SNI and `Host`, its certificate checked against the public roots. None
/// when the hub knows no public address of the server.
async fn origin(name: &str, server_addresses: &[IpAddr]) -> Option<OriginCheck> {
    let addresses = cdn::origin_addresses(server_addresses);
    if addresses.is_empty() {
        return None;
    }
    let (https, certificate) = probe_https(name, &addresses, roots()).await;
    let tried = addresses.iter().take(MAX_ADDRESSES);
    Some(OriginCheck {
        addresses: tried.map(ToString::to_string).collect(),
        https,
        certificate,
    })
}

/// The running container publishing `port` (TCP) on the server, if any.
pub fn publisher(port: u16, containers: &[ContainerInfo]) -> Option<&ContainerInfo> {
    containers.iter().find(|c| {
        c.state == ContainerState::Running
            && c.ports
                .iter()
                .any(|p| p.public == Some(port) && p.protocol == "tcp")
    })
}

/// What the server does with `port`: whether something listens on it among
/// the TCP sockets its agent reported (`None` while it reported none), and the
/// container publishing it (`publisher`), if any, with its project when it is
/// one of hinoko's. Docker can publish a port without a listening socket on
/// the host (no userland proxy): the container counts.
pub fn port_check(
    port: u16,
    listening: Option<&[ListeningPort]>,
    publisher: Option<&ContainerInfo>,
    container_project: Option<Uuid>,
) -> PortCheck {
    // An empty list means the agent could not read the host's sockets.
    let socket = listening.filter(|l| !l.is_empty()).map(|l| {
        l.iter()
            .any(|s| s.protocol == TransportProtocol::Tcp && s.port == port)
    });
    PortCheck {
        port,
        listening: if publisher.is_some() {
            Some(true)
        } else {
            socket
        },
        container: publisher.map(|c| c.name.clone()),
        container_project: publisher.and(container_project),
    }
}

/// How a check's findings add up: the status and everything that is wrong.
/// `port` is the domain's port now (a check made for another one says nothing
/// about it), `project_id` its project.
pub fn evaluate(
    check: Option<&DomainCheck>,
    port: Option<u16>,
    project_id: Uuid,
    now: DateTime<Utc>,
) -> (DomainStatus, Vec<DomainProblem>) {
    let Some(check) = check else {
        return (DomainStatus::Pending, Vec::new());
    };
    let mut down = Vec::new();
    let mut attention = Vec::new();
    down.extend(check.dns_error);
    // The hub is not among the domain's allowed addresses: nothing to say.
    let failure = |e: &DomainProblem| *e != DomainProblem::HubNotAllowed;
    if let Some(https) = &check.https {
        down.extend(https.error.filter(failure));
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
    // Behind a CDN, the name points to the CDN, and to nothing else.
    if check.points_to_server == Some(false) && check.cdn.is_none() {
        attention.push(DomainProblem::NotPointingToServer);
    }
    if let Some(origin) = &check.origin {
        if let Some(error) = origin.https.error.filter(failure) {
            // No connection while visitors are served through the CDN: most
            // likely a firewall letting only the CDN in, which is no outage.
            // A TLS handshake timeout also reads as `ConnectTimeout` (see
            // `talk`): accepted, it is attention too. A CDN closed to the
            // hub serves the allowed visitors.
            let served = check.https.as_ref().is_some_and(|h| {
                h.error.is_none_or(|e| e == DomainProblem::HubNotAllowed)
                    && h.status.is_none_or(|s| s < 500)
            });
            if served
                && matches!(
                    error,
                    DomainProblem::ConnectFailed | DomainProblem::ConnectTimeout
                )
            {
                attention.push(DomainProblem::OriginBlocked);
            } else {
                down.push(DomainProblem::OriginUnreachable);
            }
        }
        if origin.https.status.is_some_and(|s| s >= 500) {
            down.push(DomainProblem::OriginServerError);
        }
        if let Some(cert) = &origin.certificate {
            if !cert.valid {
                down.push(DomainProblem::OriginCertInvalid);
            } else if cert.not_after - now < chrono::Duration::days(EXPIRY_WARNING_DAYS) {
                attention.push(DomainProblem::OriginCertExpiring);
            }
        }
    }
    if let Some(found) = check.port.as_ref().filter(|p| Some(p.port) == port) {
        if found.listening == Some(false) {
            attention.push(DomainProblem::PortNotListening);
        }
        // One entry point per service: the port is another project's.
        if found.container_project.is_some_and(|p| p != project_id) {
            attention.push(DomainProblem::PortOtherProject);
        }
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

/// Connects to the first address that answers, then asks `GET /`; the
/// certificate is checked against `roots`.
async fn probe_https(
    hostname: &str,
    addresses: &[IpAddr],
    roots: Arc<RootCertStore>,
) -> (HttpsCheck, Option<CertificateInfo>) {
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
        let (outcome, certificate) = talk(hostname, stream, started, roots.clone()).await;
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
    roots: Arc<RootCertStore>,
) -> (Result<(u16, u32), DomainProblem>, Option<CertificateInfo>) {
    let recorder = Arc::new(Recorder::new(roots));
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
pub(crate) fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// The tunnel's root alone (PEM): what its devices trust for its names.
fn tunnel_roots(root: &str) -> Arc<RootCertStore> {
    let mut store = RootCertStore::empty();
    let added =
        CertificateDer::from_pem_slice(root.as_bytes()).is_ok_and(|der| store.add(der).is_ok());
    if added {
        Arc::new(store)
    } else {
        // Unreadable: the public roots, which vouch for none of its names.
        roots()
    }
}

pub(crate) fn roots() -> Arc<RootCertStore> {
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
    /// Checks certificates against `roots`, which are never empty.
    fn new(roots: Arc<RootCertStore>) -> Self {
        let provider = provider();
        let inner = WebPkiServerVerifier::builder_with_provider(roots, provider)
            .build()
            .expect("the roots are not empty");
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

    /// The project of the domain evaluated.
    const PROJECT: Uuid = Uuid::from_u128(1);

    fn at(day: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000 + day * 86_400, 0).unwrap()
    }

    fn check_with(
        cert_days_left: Option<i64>,
        tweak: impl FnOnce(&mut DomainCheck),
    ) -> DomainCheck {
        let mut check = DomainCheck {
            checked_at: at(0),
            probe: None,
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
            port: None,
            cdn: None,
            origin: None,
        };
        tweak(&mut check);
        check
    }

    #[test]
    fn splits_a_list_on_commas_spaces_and_new_lines() {
        assert_eq!(
            parse_list("Exemple.com, *.exemple.com exemple.fr\ntest.exemple.fr"),
            [
                "exemple.com",
                "*.exemple.com",
                "exemple.fr",
                "test.exemple.fr"
            ]
        );
        assert_eq!(
            parse_list(" a.example.com,,\r\n\tb.example.com ,A.EXAMPLE.COM "),
            ["a.example.com", "b.example.com"],
            "trimmed, lowercase, each once"
        );
        assert!(parse_list(" ,\n ").is_empty());
    }

    #[test]
    fn accepts_a_wildcard_above_a_registrable_name() {
        for (name, stored) in [
            ("*.exemple.com", "*.exemple.com"),
            ("*.Example.CO.UK", "*.example.co.uk"),
            ("*.app.example.com", "*.app.example.com"),
            ("exemple.fr", "exemple.fr"),
        ] {
            assert_eq!(validate(name), Ok(stored.into()), "{name}");
        }
    }

    #[test]
    fn refuses_misplaced_and_too_broad_wildcards() {
        use DomainRefusalReason::*;
        for (name, reason) in [
            ("*.com", WildcardTooBroad),
            ("*.co.uk", WildcardTooBroad),
            ("*.github.io", WildcardTooBroad),
            ("*", WildcardTooBroad),
            ("a.*.exemple.com", WildcardMisplaced),
            ("**.exemple.com", WildcardMisplaced),
            ("*exemple.com", WildcardMisplaced),
            ("*.*.exemple.com", WildcardMisplaced),
            ("exemple.*", WildcardMisplaced),
            ("*.", Invalid),
            ("*.localhost", Invalid),
            ("*.nas.local", Invalid),
            ("*.10.0.0.1", Invalid),
            ("*.1", Invalid),
            ("https://exemple.com", Invalid),
            ("exemple", Invalid),
        ] {
            assert_eq!(validate(name), Err(reason), "{name}");
        }
        let long = format!("*.{}.com", "a.".repeat(125));
        assert_eq!(validate(&long), Err(Invalid), "longer than 253");
    }

    #[test]
    fn a_wildcard_covers_one_label_below_it() {
        assert_eq!(
            covering_wildcard("a.exemple.com").as_deref(),
            Some("*.exemple.com")
        );
        assert_eq!(
            covering_wildcard("a.b.exemple.com").as_deref(),
            Some("*.b.exemple.com"),
            "not *.exemple.com"
        );
        assert_eq!(
            covering_wildcard("exemple.com").as_deref(),
            Some("*.com"),
            "a wildcard that cannot exist"
        );
        assert_eq!(covering_wildcard("*.exemple.com"), None);
    }

    #[test]
    fn checks_a_wildcard_through_a_random_name_below_it() {
        let probe = probe_name("*.exemple.com").unwrap();
        let label = probe.strip_suffix(".exemple.com").unwrap();
        let random = label.strip_prefix(PROBE_PREFIX).unwrap();
        assert_eq!(random.len(), 8);
        assert!(random.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(covering_wildcard(&probe).as_deref(), Some("*.exemple.com"));
        assert_ne!(probe, probe_name("*.exemple.com").unwrap());
        assert_eq!(probe_name("exemple.com"), None);
    }

    fn socket(protocol: TransportProtocol, port: u16) -> ListeningPort {
        ListeningPort {
            protocol,
            address: "0.0.0.0".into(),
            port,
            process: None,
            pid: None,
        }
    }

    fn container(name: &str, state: ContainerState, public: u16) -> ContainerInfo {
        ContainerInfo {
            id: name.into(),
            name: name.into(),
            image: "nginx".into(),
            state,
            health: None,
            exit_code: None,
            ports: vec![hinoko_protocol::ContainerPort {
                private: 80,
                public: Some(public),
                ip: Some("0.0.0.0".into()),
                protocol: "tcp".into(),
            }],
            compose_project: None,
            compose_service: None,
            working_dir: None,
            restart_count: 0,
            created_at: at(0),
            started_at: None,
            finished_at: None,
        }
    }

    #[test]
    fn tells_whether_the_port_is_listened_on_and_by_which_container() {
        let sockets = [
            socket(TransportProtocol::Tcp, 22),
            socket(TransportProtocol::Udp, 8080),
        ];
        let web = container("web-1", ContainerState::Running, 8443);
        let stopped = container("old-1", ContainerState::Exited, 8080);

        let check = |port, containers: &[ContainerInfo]| {
            port_check(port, Some(&sockets), publisher(port, containers), None)
        };

        let nothing = check(8080, std::slice::from_ref(&stopped));
        assert_eq!(
            (nothing.listening, nothing.container),
            (Some(false), None),
            "UDP and stopped containers do not count"
        );
        let ssh = check(22, &[]);
        assert_eq!((ssh.listening, ssh.container), (Some(true), None));
        let published = check(8443, &[stopped.clone(), web.clone()]);
        assert_eq!(
            (published.listening, published.container.as_deref()),
            (Some(true), Some("web-1"))
        );
        assert_eq!(
            publisher(8443, &[stopped, web]).map(|c| c.name.as_str()),
            Some("web-1")
        );
        assert_eq!(
            port_check(8080, None, None, None).listening,
            None,
            "not reported"
        );
        assert_eq!(
            port_check(8080, Some(&[]), None, None).listening,
            None,
            "unreadable"
        );
    }

    #[test]
    fn keeps_the_project_of_the_publishing_container_only() {
        let web = container("web-1", ContainerState::Running, 8443);
        let owner = Uuid::from_u128(2);
        assert_eq!(
            port_check(8443, None, Some(&web), Some(owner)).container_project,
            Some(owner)
        );
        assert_eq!(
            port_check(8443, None, None, Some(owner)).container_project,
            None,
            "no container, no project"
        );
    }

    #[test]
    fn a_port_published_by_another_project_needs_attention() {
        let published = |container_project| {
            check_with(Some(80), |c| {
                c.port = Some(PortCheck {
                    port: 8080,
                    listening: Some(true),
                    container: Some("hinoko-hub-1".into()),
                    container_project,
                })
            })
        };
        let other = published(Some(Uuid::from_u128(2)));
        assert_eq!(
            evaluate(Some(&other), Some(8080), PROJECT, at(0)),
            (
                DomainStatus::Attention,
                vec![DomainProblem::PortOtherProject]
            )
        );
        assert_eq!(
            evaluate(Some(&other), Some(3000), PROJECT, at(0)).0,
            DomainStatus::Ok,
            "checked for the port it had before"
        );
        let own = published(Some(PROJECT));
        assert_eq!(
            evaluate(Some(&own), Some(8080), PROJECT, at(0)).0,
            DomainStatus::Ok
        );
        let outside = published(None);
        assert_eq!(
            evaluate(Some(&outside), Some(8080), PROJECT, at(0)).0,
            DomainStatus::Ok,
            "a container of no hinoko project is only shown"
        );
    }

    #[test]
    fn a_port_nothing_listens_on_needs_attention() {
        let silent = check_with(Some(80), |c| {
            c.port = Some(PortCheck {
                port: 8080,
                listening: Some(false),
                container: None,
                container_project: None,
            })
        });
        assert_eq!(
            evaluate(Some(&silent), Some(8080), PROJECT, at(0)),
            (
                DomainStatus::Attention,
                vec![DomainProblem::PortNotListening]
            )
        );
        assert_eq!(
            evaluate(Some(&silent), Some(3000), PROJECT, at(0)).0,
            DomainStatus::Ok,
            "checked for the port it had before"
        );
        assert_eq!(
            evaluate(Some(&silent), None, PROJECT, at(0)).0,
            DomainStatus::Ok
        );
        let unknown = check_with(Some(80), |c| {
            c.port = Some(PortCheck {
                port: 8080,
                listening: None,
                container: None,
                container_project: None,
            })
        });
        assert_eq!(
            evaluate(Some(&unknown), Some(8080), PROJECT, at(0)).0,
            DomainStatus::Ok
        );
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
        assert_eq!(
            evaluate(None, None, PROJECT, at(0)),
            (DomainStatus::Pending, vec![])
        );
    }

    #[test]
    fn a_healthy_domain_is_ok() {
        let check = check_with(Some(80), |_| {});
        assert_eq!(
            evaluate(Some(&check), None, PROJECT, at(0)),
            (DomainStatus::Ok, vec![])
        );
    }

    #[test]
    fn a_certificate_expiring_within_14_days_needs_attention() {
        let soon = check_with(Some(13), |_| {});
        assert_eq!(
            evaluate(Some(&soon), None, PROJECT, at(0)),
            (DomainStatus::Attention, vec![DomainProblem::CertExpiring])
        );
        let later = check_with(Some(15), |_| {});
        assert_eq!(
            evaluate(Some(&later), None, PROJECT, at(0)).0,
            DomainStatus::Ok
        );
    }

    #[test]
    fn a_name_pointing_elsewhere_needs_attention() {
        let check = check_with(Some(80), |c| c.points_to_server = Some(false));
        assert_eq!(
            evaluate(Some(&check), None, PROJECT, at(0)),
            (
                DomainStatus::Attention,
                vec![DomainProblem::NotPointingToServer]
            )
        );
        // Unknown server addresses are not a problem.
        let unknown = check_with(Some(80), |c| c.points_to_server = None);
        assert_eq!(
            evaluate(Some(&unknown), None, PROJECT, at(0)).0,
            DomainStatus::Ok
        );
    }

    /// A name behind Cloudflare whose origin answered `status` with a
    /// certificate expiring in `cert_days_left` days.
    fn behind_cloudflare(status: Option<u16>, cert_days_left: Option<i64>) -> DomainCheck {
        check_with(Some(80), |c| {
            c.addresses = vec!["104.21.3.4".into()];
            c.points_to_server = Some(false);
            c.cdn = Some(hinoko_protocol::Cdn::Cloudflare);
            c.origin = Some(OriginCheck {
                addresses: vec!["198.51.100.7".into()],
                https: HttpsCheck {
                    status,
                    error: status.is_none().then_some(DomainProblem::ConnectFailed),
                    latency_ms: status.map(|_| 12),
                },
                certificate: cert_days_left.map(|days| CertificateInfo {
                    issuer: "Let's Encrypt".into(),
                    not_before: at(-60),
                    not_after: at(days),
                    valid: true,
                    error: None,
                }),
            });
        })
    }

    #[test]
    fn a_name_behind_a_cdn_is_not_pointing_elsewhere() {
        let check = behind_cloudflare(Some(200), Some(80));
        assert_eq!(
            evaluate(Some(&check), None, PROJECT, at(0)),
            (DomainStatus::Ok, vec![])
        );
        let unchecked = check_with(Some(80), |c| {
            c.points_to_server = Some(false);
            c.cdn = Some(hinoko_protocol::Cdn::Cloudflare);
        });
        assert_eq!(
            evaluate(Some(&unchecked), None, PROJECT, at(0)),
            (DomainStatus::Ok, vec![]),
            "no public address of the server to check the origin at"
        );
    }

    #[test]
    fn a_failing_origin_marks_a_domain_behind_a_cdn_down() {
        let tls_failed = check_with(Some(80), |c| {
            *c = DomainCheck {
                origin: Some(OriginCheck {
                    https: HttpsCheck {
                        status: None,
                        error: Some(DomainProblem::TlsFailed),
                        latency_ms: None,
                    },
                    ..behind_cloudflare(None, None).origin.unwrap()
                }),
                ..behind_cloudflare(Some(200), None)
            }
        });
        assert_eq!(
            evaluate(Some(&tls_failed), None, PROJECT, at(0)),
            (DomainStatus::Down, vec![DomainProblem::OriginUnreachable])
        );
        let broken = behind_cloudflare(Some(502), Some(80));
        assert_eq!(
            evaluate(Some(&broken), None, PROJECT, at(0)),
            (DomainStatus::Down, vec![DomainProblem::OriginServerError])
        );
        let mut invalid = behind_cloudflare(Some(200), Some(80));
        let cert = invalid
            .origin
            .as_mut()
            .unwrap()
            .certificate
            .as_mut()
            .unwrap();
        cert.valid = false;
        cert.error = Some("invalid peer certificate: UnknownIssuer".into());
        assert_eq!(
            evaluate(Some(&invalid), None, PROJECT, at(0)),
            (DomainStatus::Down, vec![DomainProblem::OriginCertInvalid])
        );
    }

    #[test]
    fn an_origin_nobody_connects_to_needs_attention_while_the_cdn_serves() {
        let refused = behind_cloudflare(None, None);
        assert_eq!(
            evaluate(Some(&refused), None, PROJECT, at(0)),
            (DomainStatus::Attention, vec![DomainProblem::OriginBlocked])
        );
        let mut timed_out = behind_cloudflare(None, None);
        timed_out.origin.as_mut().unwrap().https.error = Some(DomainProblem::ConnectTimeout);
        assert_eq!(
            evaluate(Some(&timed_out), None, PROJECT, at(0)),
            (DomainStatus::Attention, vec![DomainProblem::OriginBlocked])
        );
        let mut edge_error = behind_cloudflare(None, None);
        edge_error.https.as_mut().unwrap().status = Some(522);
        assert_eq!(
            evaluate(Some(&edge_error), None, PROJECT, at(0)),
            (
                DomainStatus::Down,
                vec![DomainProblem::ServerError, DomainProblem::OriginUnreachable]
            ),
            "the CDN cannot reach it either"
        );
        let mut edge_down = behind_cloudflare(None, None);
        edge_down.https = None;
        assert_eq!(
            evaluate(Some(&edge_down), None, PROJECT, at(0)).1,
            [DomainProblem::OriginUnreachable]
        );
    }

    #[test]
    fn an_origin_certificate_expiring_within_14_days_needs_attention() {
        let soon = behind_cloudflare(Some(200), Some(13));
        assert_eq!(
            evaluate(Some(&soon), None, PROJECT, at(0)),
            (
                DomainStatus::Attention,
                vec![DomainProblem::OriginCertExpiring]
            )
        );
        let later = behind_cloudflare(Some(200), Some(15));
        assert_eq!(
            evaluate(Some(&later), None, PROJECT, at(0)).0,
            DomainStatus::Ok
        );
        let both = check_with(Some(10), |c| {
            *c = DomainCheck {
                certificate: c.certificate.clone(),
                ..behind_cloudflare(Some(200), Some(5))
            }
        });
        assert_eq!(
            evaluate(Some(&both), None, PROJECT, at(0)).1,
            [
                DomainProblem::CertExpiring,
                DomainProblem::OriginCertExpiring
            ],
            "the edge's and the origin's, each"
        );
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
            evaluate(Some(&no_dns), None, PROJECT, at(0)),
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
            evaluate(Some(&refused), None, PROJECT, at(0)),
            (DomainStatus::Down, vec![DomainProblem::ConnectFailed])
        );
        let broken = check_with(Some(80), |c| c.https.as_mut().unwrap().status = Some(502));
        assert_eq!(
            evaluate(Some(&broken), None, PROJECT, at(0)),
            (DomainStatus::Down, vec![DomainProblem::ServerError])
        );
        // A 404 or a redirect is an answer: a domain that redirects is up.
        for status in [301, 307, 308, 403, 404] {
            let answered = check_with(Some(80), |c| {
                c.https.as_mut().unwrap().status = Some(status)
            });
            assert_eq!(
                evaluate(Some(&answered), None, PROJECT, at(0)).0,
                DomainStatus::Ok
            );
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
            evaluate(Some(&check), None, PROJECT, at(0)),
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

    #[test]
    fn a_hub_not_allowed_on_a_limited_domain_is_no_problem() {
        let refused = check_with(Some(80), |c| c.https = Some(hub_not_allowed()));
        assert_eq!(
            evaluate(Some(&refused), None, PROJECT, at(0)),
            (DomainStatus::Ok, vec![])
        );
        // Its certificate is still checked.
        let expiring = check_with(Some(3), |c| c.https = Some(hub_not_allowed()));
        assert_eq!(
            evaluate(Some(&expiring), None, PROJECT, at(0)),
            (DomainStatus::Attention, vec![DomainProblem::CertExpiring])
        );
        let mut behind = behind_cloudflare(None, Some(80));
        behind.origin.as_mut().unwrap().https = hub_not_allowed();
        behind.https = Some(hub_not_allowed());
        assert_eq!(
            evaluate(Some(&behind), None, PROJECT, at(0)),
            (DomainStatus::Ok, vec![])
        );
    }

    fn https(status: Option<u16>, error: Option<DomainProblem>) -> HttpsCheck {
        HttpsCheck {
            status,
            error,
            latency_ms: status.map(|_| 30),
        }
    }

    fn certificate() -> CertificateInfo {
        CertificateInfo {
            issuer: "Let's Encrypt".into(),
            not_before: at(-60),
            not_after: at(30),
            valid: true,
            error: None,
        }
    }

    #[test]
    fn only_a_request_closed_after_the_handshake_of_a_limited_domain_is_a_refusal() {
        let closed = https(None, Some(DomainProblem::RequestFailed));
        let cert = certificate();
        assert_eq!(
            refusals(Some(closed.clone()), Some(&cert), None, None, true),
            (Some(hub_not_allowed()), None)
        );
        assert_eq!(
            refusals(Some(closed.clone()), Some(&cert), None, None, false).0,
            Some(closed.clone()),
            "no allowed addresses: a failure"
        );
        assert_eq!(
            refusals(Some(closed.clone()), None, None, None, true).0,
            Some(closed),
            "no handshake: not its proxy"
        );
        for other in [
            https(None, Some(DomainProblem::TlsFailed)),
            https(None, Some(DomainProblem::RequestTimeout)),
            https(Some(502), None),
            https(Some(200), None),
            https(Some(CDN_EMPTY_ANSWER), None),
        ] {
            assert_eq!(
                refusals(Some(other.clone()), Some(&cert), None, None, true).0,
                Some(other),
                "not behind a CDN"
            );
        }
    }

    fn origin_failing(error: DomainProblem) -> OriginCheck {
        OriginCheck {
            addresses: vec!["198.51.100.7".into()],
            https: https(None, Some(error)),
            certificate: (error == DomainProblem::RequestFailed).then(certificate),
        }
    }

    #[test]
    fn behind_a_cdn_its_error_for_the_origins_refusal_is_one_too() {
        let cert = certificate();
        let edge = || Some(https(Some(CDN_EMPTY_ANSWER), None));
        let cloudflare = Some(Cdn::Cloudflare);
        let (seen, origin_seen) = refusals(
            edge(),
            Some(&cert),
            cloudflare,
            Some(origin_failing(DomainProblem::RequestFailed)),
            true,
        );
        assert_eq!(seen, Some(hub_not_allowed()));
        assert_eq!(origin_seen.unwrap().https, hub_not_allowed());
        // An origin that answers, or fails its TLS: the CDN's error stays one.
        for error in [DomainProblem::TlsFailed, DomainProblem::RequestTimeout] {
            let (seen, _) = refusals(
                edge(),
                Some(&cert),
                cloudflare,
                Some(origin_failing(error)),
                true,
            );
            assert_eq!(seen, edge(), "{error:?}");
        }
        let answered = OriginCheck {
            https: https(Some(200), None),
            ..origin_failing(DomainProblem::RequestFailed)
        };
        let (seen, _) = refusals(edge(), Some(&cert), cloudflare, Some(answered), true);
        assert_eq!(seen, edge());
        let (seen, _) = refusals(
            Some(https(Some(502), None)),
            Some(&cert),
            cloudflare,
            Some(origin_failing(DomainProblem::RequestFailed)),
            true,
        );
        assert_eq!(seen, Some(https(Some(502), None)));
        // No allowed addresses: the CDN's error is one.
        let (seen, _) = refusals(edge(), Some(&cert), cloudflare, None, false);
        assert_eq!(seen, edge());
    }

    #[test]
    fn behind_a_cdn_an_origin_the_hub_cannot_ask_says_nothing_against_a_refusal() {
        let cert = certificate();
        let edge = || Some(https(Some(CDN_EMPTY_ANSWER), None));
        let cloudflare = Some(Cdn::Cloudflare);
        // No public address of the server: its origin is not checked.
        assert_eq!(
            refusals(edge(), Some(&cert), cloudflare, None, true),
            (Some(hub_not_allowed()), None)
        );
        // A firewall letting only the CDN in.
        for error in [DomainProblem::ConnectFailed, DomainProblem::ConnectTimeout] {
            let (seen, origin_seen) = refusals(
                edge(),
                Some(&cert),
                cloudflare,
                Some(origin_failing(error)),
                true,
            );
            assert_eq!(seen, Some(hub_not_allowed()), "{error:?}");
            assert_eq!(origin_seen.unwrap().https.error, Some(error));
        }
    }

    #[test]
    fn a_limited_domain_behind_a_cdn_the_hub_cannot_check_directly_is_up() {
        // The server has no public address: no origin check.
        let mut unchecked = behind_cloudflare(None, None);
        unchecked.origin = None;
        unchecked.https = Some(https(Some(CDN_EMPTY_ANSWER), None));
        assert_eq!(
            evaluate(Some(&unchecked), None, PROJECT, at(0)).0,
            DomainStatus::Down,
            "not limited: the CDN's error is one"
        );
        let (edge, origin) = refusals(
            unchecked.https.clone(),
            unchecked.certificate.as_ref(),
            unchecked.cdn,
            None,
            true,
        );
        unchecked.https = edge;
        unchecked.origin = origin;
        assert_eq!(
            evaluate(Some(&unchecked), None, PROJECT, at(0)),
            (DomainStatus::Ok, vec![])
        );
        // Its firewall lets only the CDN in: as without limits.
        let mut blocked = behind_cloudflare(None, None);
        let (edge, origin) = refusals(
            Some(https(Some(CDN_EMPTY_ANSWER), None)),
            blocked.certificate.as_ref(),
            blocked.cdn,
            blocked.origin.take(),
            true,
        );
        blocked.https = edge;
        blocked.origin = origin;
        assert_eq!(
            evaluate(Some(&blocked), None, PROJECT, at(0)),
            (DomainStatus::Attention, vec![DomainProblem::OriginBlocked])
        );
    }

    /// A TLS server for `a.example.com` on loopback, with a certificate of
    /// its own: it reads a request, writes `answer` if any, and closes.
    async fn tls_server(answer: Option<&'static str>) -> std::net::SocketAddr {
        let key = rcgen::generate_simple_self_signed(vec!["a.example.com".to_owned()]).unwrap();
        let cert = key.cert.der().clone();
        let private =
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.signing_key.serialize_der().into());
        let config = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], private)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = tls.read(&mut buf).await;
            if let Some(answer) = answer {
                tls.write_all(answer.as_bytes()).await.unwrap();
            }
            let _ = tls.shutdown().await;
        });
        addr
    }

    #[tokio::test]
    async fn a_proxy_closing_the_request_still_shows_its_certificate() {
        let addr = tls_server(None).await;
        let stream = TcpStream::connect(addr).await.unwrap();
        let (outcome, certificate) = talk("a.example.com", stream, Instant::now(), roots()).await;
        assert_eq!(outcome, Err(DomainProblem::RequestFailed));
        let certificate = certificate.expect("the handshake went through");
        let closed = https(None, Some(DomainProblem::RequestFailed));
        assert_eq!(
            refusals(Some(closed), Some(&certificate), None, None, true).0,
            Some(hub_not_allowed())
        );

        let addr = tls_server(Some("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")).await;
        let stream = TcpStream::connect(addr).await.unwrap();
        let (outcome, _) = talk("a.example.com", stream, Instant::now(), roots()).await;
        assert_eq!(outcome.map(|(status, _)| status), Ok(200));
    }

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
