//! What checking a domain does: DNS (A and AAAA), an HTTPS request, and the
//! TLS certificate the server presents. Every step has a timeout, so a check
//! always ends; what went wrong is a `DomainProblem`, never an error.

use std::{
    net::{IpAddr, Ipv4Addr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use hinoko_protocol::{
    Cdn, CertificateInfo, ContainerInfo, ContainerState, DomainCheck, DomainProblem,
    DomainRefusalReason, DomainStatus, HttpsCheck, ListeningPort, OriginCheck, PortCheck,
    Timestamp, TransportProtocol,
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

use crate::{
    http::tls::{provider, roots},
    proxy::cdn,
};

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
    let checked_at = Timestamp::now();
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
    now: Timestamp,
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
        } else if cert.not_after - now < time::Duration::days(EXPIRY_WARNING_DAYS) {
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
            } else if cert.not_after - now < time::Duration::days(EXPIRY_WARNING_DAYS) {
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
    (outcome, recorder.certificate(Timestamp::now()))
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
    fn certificate(&self, now: Timestamp) -> Option<CertificateInfo> {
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
    now: Timestamp,
) -> Option<CertificateInfo> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    let issuer = cert.issuer();
    let name = issuer
        .iter_organization()
        .chain(issuer.iter_common_name())
        .find_map(|attr| attr.as_str().ok())
        .map_or_else(|| issuer.to_string(), str::to_string);
    let validity = cert.validity();
    let not_before = Timestamp::from_unix_seconds(validity.not_before.timestamp())?;
    let not_after = Timestamp::from_unix_seconds(validity.not_after.timestamp())?;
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
mod tests;
