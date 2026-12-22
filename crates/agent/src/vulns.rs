//! Vulnerability scans, run in the server's scanner: an optional container
//! of Trivy, the `scanner` service of hinoko's Compose project or a container
//! named `hinoko-scanner`, that sees the server's root at `/host` and its
//! Docker. The agent runs `trivy` there with `docker exec`, one location at a
//! time: the system packages, each image a running container uses, then each
//! project's folder for its lockfiles. The container's CPU and memory limits
//! hold every scan, and nothing listens: the agent reads Trivy's JSON.
//!
//! On a server without a scanner, a one-off scan runs in a temporary one:
//! a container of the same pinned image, mounts and limits, created for the
//! scan and removed after it, whatever the outcome. One left over by an
//! interrupted scan goes at the agent's start and before the next one-off
//! scan. Trivy's database lives in that container and goes with it: a kept
//! one would be over 6 hours old at the next one-off scan, and downloaded
//! again anyway.
//!
//! A scan runs on its own, past the connection that asked for it; its
//! findings wait for the next connection when the hub is gone meanwhile.

use std::{
    collections::{BTreeSet, HashSet},
    io,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use hinoko_protocol::{
    AgentError, AgentMessage, AgentReply, ContainerState, InstalledSoftware, ScanProject,
    ScannedLocation, ScannerStatus, Timestamp, VulnFinding, VulnLocation, VulnSeverity,
    VulnerabilityScan, paths,
};
use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite},
    sync::Notify,
};

use crate::{docker::Docker, files::Failure};

/// The scanner's Compose service, in hinoko's own Compose project.
const SCANNER_SERVICE: &str = "scanner";
/// The scanner's container, on a server whose agent runs without Compose.
const SCANNER_CONTAINER: &str = "hinoko-scanner";
/// Where the scanner's container sees the server's root.
const SCANNER_ROOT: &str = "/host";
/// The temporary scanner of a one-off scan.
const ONE_OFF_CONTAINER: &str = "hinoko-scanner-once";
/// The label telling the temporary scanner from another container of its name.
const ROLE_LABEL: &str = "hinoko.role";
const ONE_OFF_ROLE: &str = "scanner-once";
/// The scanner's image, the same as the `scanner` service of
/// `docker-compose.yml` (a test checks it).
pub const SCANNER_IMAGE: &str =
    "aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36";
/// The temporary scanner's limits: those of the `scanner` service by default.
const ONE_OFF_NANO_CPUS: i64 = 1_000_000_000;
const ONE_OFF_MEMORY: i64 = 1 << 30;
/// Longest pull of the scanner's image.
const PULL_TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// Longest scan of one location: the first one downloads Trivy's database.
const LOCATION_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// Largest report Trivy may print for one location. The report is read as
/// it comes, so this bounds the reading, not the memory it takes: a host's
/// report passes 64 MiB with the kernel's findings alone.
const MAX_OUTPUT: usize = 1 << 30;
/// Bytes of the report in flight between Trivy and its reader.
const PIPE_BUFFER: usize = 1 << 16;
/// Most findings kept for one location: the exploited vulnerabilities, then
/// the most severe.
const MAX_FINDINGS: usize = 5_000;
/// Longest vulnerability title kept, in characters.
const MAX_TITLE: usize = 200;
/// Longest error kept, in characters.
const MAX_ERROR: usize = 500;
/// Largest scan sent, in bytes of JSON: the hub reads a WebSocket frame of
/// up to 16 MiB, and each message goes in one frame.
const MAX_MESSAGE: usize = 12 << 20;
/// How often the agent looks whether the scanner runs.
const STATUS_EVERY: Duration = Duration::from_secs(60);
/// Folders of the server the system scan skips: no system package lives
/// there, and some are huge (Docker's layers, the projects).
const HOST_SKIPPED: &[&str] = &[
    "proc",
    "sys",
    "dev",
    "run",
    "tmp",
    "mnt",
    "media",
    "home",
    "root",
    "srv",
    "opt",
    "snap",
    "lost+found",
    "var/lib/docker",
    "var/lib/containerd",
    "var/lib/kubelet",
    "var/backups",
    "var/cache",
    "var/log",
    "var/tmp",
];

/// The vulnerabilities the hub knows to be exploited: left out last.
type Exploited = Arc<HashSet<String>>;

tokio::task_local! {
    /// Those of the report being read, for the list that leaves findings out
    /// as it reads them: `serde` hands it nothing else.
    static EXPLOITED: Exploited;
}

/// The server's scanner, across connections.
pub struct Scanner {
    docker: Docker,
    /// hinoko's Compose project, where the scanner is a service.
    own_compose: Option<String>,
    scanning: AtomicBool,
    /// The findings of the last scan, until a connection sends them.
    unsent: Mutex<Option<VulnerabilityScan>>,
    /// A scan started or ended.
    changed: Notify,
}

impl Scanner {
    pub fn new(docker: Docker, own_compose: Option<String>) -> Self {
        Self {
            docker,
            own_compose,
            scanning: AtomicBool::new(false),
            unsent: Mutex::new(None),
            changed: Notify::new(),
        }
    }

    /// The scanner's running container: the `scanner` service of hinoko's
    /// Compose project, or else the container named `hinoko-scanner`.
    async fn container(&self) -> Option<String> {
        if let Some(project) = &self.own_compose
            && let Ok(Some(id)) = self
                .docker
                .service_container(project, SCANNER_SERVICE)
                .await
        {
            return Some(id);
        }
        match self.docker.details(SCANNER_CONTAINER).await {
            Ok(Some(details)) if details.state == ContainerState::Running => Some(details.id),
            _ => None,
        }
    }

    async fn status(&self) -> ScannerStatus {
        ScannerStatus {
            available: self.container().await.is_some(),
            scanning: self.scanning.load(Ordering::SeqCst),
        }
    }

    /// Starts a scan, unless one runs already: in the scanner, or else in a
    /// temporary one when `one_off`. What `exploited` names is left out last.
    pub async fn start(
        self: &Arc<Self>,
        projects: Vec<ScanProject>,
        one_off: bool,
        exploited: Vec<String>,
    ) -> AgentReply {
        let container = self.container().await;
        if container.is_none() && !one_off {
            return AgentReply::Error {
                code: AgentError::NoScanner,
                message: format!(
                    "no scanner runs on this server: no {SCANNER_SERVICE} service in hinoko's \
                     Compose project, no container named {SCANNER_CONTAINER}"
                ),
            };
        }
        if self.scanning.swap(true, Ordering::SeqCst) {
            return AgentReply::ScanStarted;
        }
        self.changed.notify_one();
        let scanner = self.clone();
        tokio::spawn(async move {
            let exploited: Exploited = Arc::new(exploited.into_iter().collect());
            let mut scan = match container {
                Some(container) => scanner.scan(&container, &projects, &exploited).await,
                None => scanner.scan_once(&projects, &exploited).await,
            };
            let dropped = fit(&mut scan, MAX_MESSAGE, &exploited);
            if dropped > 0 {
                tracing::warn!(dropped, "too many findings: the least severe are left out");
            }
            tracing::info!(
                locations = scan.locations.len(),
                findings = scan
                    .locations
                    .iter()
                    .map(|l| l.findings.len())
                    .sum::<usize>(),
                "vulnerability scan done"
            );
            *scanner.unsent.lock().expect("scanner lock poisoned") = Some(scan);
            scanner.scanning.store(false, Ordering::SeqCst);
            scanner.changed.notify_one();
        });
        AgentReply::ScanStarted
    }

    /// Tells the hub of one connection how the scanner is, now and when it
    /// changes, and sends the findings of each scan that ends.
    pub async fn report(self: Arc<Self>, out: tokio::sync::mpsc::UnboundedSender<AgentMessage>) {
        let mut told = None;
        let mut tick = tokio::time::interval(STATUS_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let unsent = self.unsent.lock().expect("scanner lock poisoned").take();
            if let Some(scan) = unsent
                && let Err(unsent) = out.send(AgentMessage::Vulnerabilities(scan))
            {
                // Gone: the next connection sends it.
                if let AgentMessage::Vulnerabilities(scan) = unsent.0 {
                    *self.unsent.lock().expect("scanner lock poisoned") = Some(scan);
                }
                return;
            }
            let status = self.status().await;
            if told != Some(status) {
                if out.send(AgentMessage::Scanner(status)).is_err() {
                    return;
                }
                told = Some(status);
            }
            tokio::select! {
                _ = tick.tick() => {}
                () = self.changed.notified() => {}
            }
        }
    }

    /// Removes the temporary scanner an interrupted one-off scan left.
    pub async fn clean_up(&self) {
        if let Err(failure) = self.remove_once().await {
            tracing::warn!(message = %failure.message, "cannot remove the temporary scanner");
        }
    }

    /// Scans in a temporary scanner, then removes it.
    async fn scan_once(
        &self,
        projects: &[ScanProject],
        exploited: &Exploited,
    ) -> VulnerabilityScan {
        let scanned_at = Timestamp::now();
        tracing::info!("one-off vulnerability scan: starting a temporary scanner");
        let scan = match self.start_once().await {
            Ok(id) => self.scan(&id, projects, exploited).await,
            Err(failure) => {
                tracing::warn!(message = %failure.message, "cannot start the temporary scanner");
                not_scanned(scanned_at, projects, &failure.message)
            }
        };
        if let Err(failure) = self.remove_once().await {
            tracing::warn!(message = %failure.message, "cannot remove the temporary scanner");
        }
        scan
    }

    /// Creates and starts the temporary scanner, once the one an earlier
    /// scan left is gone: its id.
    async fn start_once(&self) -> Result<String, Failure> {
        self.remove_once().await?;
        if !self.docker.has_image(SCANNER_IMAGE).await? {
            tracing::info!(image = SCANNER_IMAGE, "pulling the scanner's image");
            self.docker.pull(SCANNER_IMAGE, PULL_TIMEOUT).await?;
        }
        let id = self
            .docker
            .create(ONE_OFF_CONTAINER, &one_off_spec())
            .await?;
        self.docker.start(&id).await?;
        Ok(id)
    }

    /// Removes the temporary scanner, if there is one: never another
    /// container of its name.
    async fn remove_once(&self) -> Result<(), Failure> {
        match self.docker.details(ONE_OFF_CONTAINER).await? {
            Some(container)
                if container.labels.get(ROLE_LABEL).map(String::as_str) == Some(ONE_OFF_ROLE) =>
            {
                self.docker.remove_with_volumes(&container.id).await
            }
            Some(_) => Err(Failure::new(
                AgentError::AlreadyExists,
                format!("another container is named {ONE_OFF_CONTAINER}"),
            )),
            None => Ok(()),
        }
    }

    /// Scans every location, one after the other.
    async fn scan(
        &self,
        container: &str,
        projects: &[ScanProject],
        exploited: &Exploited,
    ) -> VulnerabilityScan {
        let scanned_at = Timestamp::now();
        let mut version = None;
        let mut locations = Vec::new();
        let mut images_error = None;

        let mut host = vec![
            "rootfs".to_owned(),
            "--pkg-types".to_owned(),
            "os".to_owned(),
        ];
        for dir in HOST_SKIPPED {
            host.push("--skip-dirs".to_owned());
            host.push(format!("{SCANNER_ROOT}/{dir}"));
        }
        host.push(SCANNER_ROOT.to_owned());
        locations.push(
            self.location(
                container,
                VulnLocation::Host,
                &host,
                exploited,
                &mut version,
            )
            .await,
        );

        match self.docker.images_in_use().await {
            Ok(images) => {
                for (image, containers) in without_one_off(images) {
                    let args = [
                        "image".to_owned(),
                        "--image-src".to_owned(),
                        "docker".to_owned(),
                        image.clone(),
                    ];
                    let location = VulnLocation::Image {
                        image: image.clone(),
                    };
                    let mut scanned = self
                        .location(container, location, &args, exploited, &mut version)
                        .await;
                    scanned.containers = containers;
                    scanned.software.extend(image_software(&image));
                    scanned.software.sort();
                    scanned.software.dedup();
                    locations.push(scanned);
                }
            }
            Err(failure) => {
                tracing::warn!(message = %failure.message, "cannot list the images in use");
                images_error = Some(failure.message.chars().take(MAX_ERROR).collect());
            }
        }

        for project in projects {
            let location = VulnLocation::Project {
                project_id: project.id,
            };
            let Some(path) = paths::normalize(&project.path).filter(|p| p != "/") else {
                locations.push(failed(location, "not a project folder"));
                continue;
            };
            let args = [
                "fs".to_owned(),
                "--skip-dirs".to_owned(),
                "**/node_modules".to_owned(),
                "--skip-dirs".to_owned(),
                "**/.git".to_owned(),
                format!("{SCANNER_ROOT}{path}"),
            ];
            locations.push(
                self.location(container, location, &args, exploited, &mut version)
                    .await,
            );
        }
        VulnerabilityScan {
            scanned_at,
            scanner_version: version,
            locations,
            images_error,
        }
    }

    /// Runs `trivy <args>` for one location and reads its report.
    async fn location(
        &self,
        container: &str,
        location: VulnLocation,
        args: &[String],
        exploited: &Exploited,
        version: &mut Option<String>,
    ) -> ScannedLocation {
        let (command, target) = args.split_at(1);
        let mut cmd: Vec<&str> = vec!["trivy", &command[0]];
        cmd.extend([
            "--quiet",
            "--format",
            "json",
            "--scanners",
            "vuln",
            "--list-all-pkgs",
            "--timeout",
            "30m",
            // Nothing about the server leaves it but the database download.
            "--disable-telemetry",
            "--skip-version-check",
        ]);
        cmd.extend(target.iter().map(String::as_str));
        // Read as Trivy prints it, keeping only what hinoko stores.
        let (writer, reader) = tokio::io::duplex(PIPE_BUFFER);
        let runtime = tokio::runtime::Handle::current();
        let reading = location.clone();
        let exploited = exploited.clone();
        let parser = tokio::task::spawn_blocking(move || {
            parse(
                io::BufReader::new(Blocking { reader, runtime }),
                reading,
                exploited,
            )
        });
        let mut out = Capped::new(writer, MAX_OUTPUT);
        let ran = self
            .docker
            .exec_piped(
                container,
                &cmd,
                None::<tokio::io::Empty>,
                &mut out,
                LOCATION_TIMEOUT,
            )
            .await;
        // The end of the report, for its reader.
        drop(out);
        let parsed = parser.await;
        let piped = match ran {
            Ok(piped) => piped,
            // A reader that stopped on a broken report stops the command.
            Err(failure) => {
                return failed(
                    location,
                    &match parsed {
                        Ok(Err(err)) if !err.is_eof() => {
                            format!("cannot read the scanner's report: {err}")
                        }
                        _ => failure.message,
                    },
                );
            }
        };
        if piped.exit_code != Some(0) {
            let error = clean_error(&piped.stderr);
            return failed(
                location,
                if error.is_empty() {
                    "the scanner failed"
                } else {
                    &error
                },
            );
        }
        match parsed {
            Ok(Ok((scanned, scanner_version))) => {
                if version.is_none() {
                    *version = scanner_version;
                }
                scanned
            }
            Ok(Err(err)) => failed(
                location,
                &format!("cannot read the scanner's report: {err}"),
            ),
            Err(err) => failed(
                location,
                &format!("cannot read the scanner's report: {err}"),
            ),
        }
    }
}

/// The temporary scanner: the `scanner` service of `docker-compose.yml`,
/// with the database in the container rather than a volume.
fn one_off_spec() -> serde_json::Value {
    serde_json::json!({
        "Image": SCANNER_IMAGE,
        "Entrypoint": ["sleep"],
        "Cmd": ["infinity"],
        // Nothing about the server leaves it but the database download.
        "Env": ["TRIVY_DISABLE_TELEMETRY=true", "TRIVY_SKIP_VERSION_CHECK=true"],
        "Labels": { ROLE_LABEL: ONE_OFF_ROLE },
        "HostConfig": {
            "Init": true,
            "NanoCpus": ONE_OFF_NANO_CPUS,
            "Memory": ONE_OFF_MEMORY,
            "Binds": [
                format!("/:{SCANNER_ROOT}:ro"),
                "/var/run/docker.sock:/var/run/docker.sock:ro",
            ],
            "RestartPolicy": { "Name": "no" },
        },
    })
}

/// The images in use, but for the temporary scanner's: it is no workload of
/// the server, and gone once the scan ends.
fn without_one_off(images: Vec<(String, Vec<String>)>) -> Vec<(String, Vec<String>)> {
    images
        .into_iter()
        .filter_map(|(image, mut containers)| {
            containers.retain(|c| c != ONE_OFF_CONTAINER);
            (!containers.is_empty()).then_some((image, containers))
        })
        .collect()
}

/// A scan whose scanner could not start: every location failed, so the hub
/// keeps what the last scan found.
fn not_scanned(scanned_at: Timestamp, projects: &[ScanProject], error: &str) -> VulnerabilityScan {
    let error: String = error.chars().take(MAX_ERROR).collect();
    let mut locations = vec![failed(VulnLocation::Host, &error)];
    locations.extend(
        projects
            .iter()
            .map(|p| failed(VulnLocation::Project { project_id: p.id }, &error)),
    );
    VulnerabilityScan {
        scanned_at,
        scanner_version: None,
        locations,
        images_error: Some(error),
    }
}

/// Drops the least severe findings, across the locations, until the scan
/// fits in `budget` bytes of JSON, those of `exploited` once no other is
/// left; how many it dropped, which each location counts too. Each
/// location's findings are sorted, those dropped last first.
fn fit(scan: &mut VulnerabilityScan, budget: usize, exploited: &HashSet<String>) -> usize {
    let mut size = json_len(scan);
    let mut dropped = 0;
    let order = [false, true]
        .into_iter()
        .flat_map(|known| VulnSeverity::ALL.map(|severity| (known, severity)));
    for (known, severity) in order {
        loop {
            let mut any = false;
            for location in &mut scan.locations {
                if size <= budget {
                    return dropped;
                }
                if location
                    .findings
                    .last()
                    .is_some_and(|f| f.severity == severity && exploited.contains(&f.id) == known)
                    && let Some(finding) = location.findings.pop()
                {
                    // With the comma before it, unless it was alone.
                    let comma = usize::from(!location.findings.is_empty());
                    size = size.saturating_sub(json_len(&finding) + comma);
                    size -= json_len(&location.left_out);
                    location.left_out = location.left_out.saturating_add(1);
                    size += json_len(&location.left_out);
                    dropped += 1;
                    any = true;
                }
            }
            if !any {
                break;
            }
        }
    }
    dropped
}

fn json_len(value: &impl serde::Serialize) -> usize {
    serde_json::to_vec(value).map_or(0, |json| json.len())
}

fn failed(location: VulnLocation, error: &str) -> ScannedLocation {
    ScannedLocation {
        location,
        error: Some(error.chars().take(MAX_ERROR).collect()),
        os: None,
        os_end_of_life: false,
        packages: 0,
        files: Vec::new(),
        containers: Vec::new(),
        software: Vec::new(),
        findings: Vec::new(),
        left_out: 0,
    }
}

/// What Trivy printed on its error output, without its log prefixes
/// (`2026-12-14T03:00:00Z\tFATAL\t`), on one line.
fn clean_error(stderr: &str) -> String {
    let text = stderr
        .lines()
        .map(|line| {
            let mut fields = line.splitn(3, '\t');
            match (fields.next(), fields.next(), fields.next()) {
                (Some(at), Some(level), Some(rest))
                    if at.contains('T') && level.chars().all(|c| c.is_ascii_uppercase()) =>
                {
                    rest.replace('\t', " ")
                }
                _ => line.replace('\t', " "),
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    text.chars().take(MAX_ERROR).collect()
}

/// What `trivy` prints, passed on up to a number of bytes.
struct Capped<W> {
    inner: W,
    left: usize,
}

impl<W> Capped<W> {
    fn new(inner: W, limit: usize) -> Self {
        Self { inner, left: limit }
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for Capped<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if data.len() > this.left {
            return Poll::Ready(Err(io::Error::other("the scanner's report is too large")));
        }
        let written = Pin::new(&mut this.inner).poll_write(cx, data);
        if let Poll::Ready(Ok(n)) = written {
            this.left -= n;
        }
        written
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// An async stream read from a blocking thread, for `serde_json`.
struct Blocking<R> {
    reader: R,
    runtime: tokio::runtime::Handle,
}

impl<R: AsyncRead + Unpin> io::Read for Blocking<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.runtime.block_on(self.reader.read(buf))
    }
}

// ---------------------------------------------------------------- Trivy's report

/// Trivy's JSON report, as far as hinoko reads it.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct Report {
    trivy: Option<Tool>,
    metadata: Metadata,
    results: Option<Vec<TrivyResult>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct Tool {
    version: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct Metadata {
    #[serde(rename = "OS")]
    os: Option<Os>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct Os {
    family: String,
    name: String,
    /// End of service life: the distribution gets no fixes anymore.
    #[serde(rename = "EOSL")]
    eosl: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct TrivyResult {
    target: String,
    /// `os-pkgs` or `lang-pkgs`.
    class: String,
    packages: Option<Vec<Package>>,
    vulnerabilities: Option<Vulnerabilities>,
}

/// A result's vulnerabilities, those to keep picked as they are read: a
/// result holds no more than twice what a location keeps, however many Trivy
/// prints.
#[derive(Debug, Default)]
struct Vulnerabilities {
    kept: Vec<TrivyVulnerability>,
    left_out: usize,
}

impl<'de> Deserialize<'de> for Vulnerabilities {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Kept;

        impl<'de> serde::de::Visitor<'de> for Kept {
            type Value = Vulnerabilities;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a list of vulnerabilities")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let exploited = EXPLOITED.get();
                let mut kept = Vec::new();
                let mut left_out = 0;
                while let Some(vuln) = seq.next_element::<TrivyVulnerability>()? {
                    if vuln.vulnerability_id.is_empty() {
                        continue;
                    }
                    kept.push(vuln);
                    if kept.len() >= 2 * MAX_FINDINGS {
                        left_out += keep_first(&mut kept, &exploited);
                    }
                }
                Ok(Vulnerabilities { kept, left_out })
            }
        }

        deserializer.deserialize_seq(Kept)
    }
}

/// Whether Trivy names a version that fixes the vulnerability.
fn fixable(version: &Option<String>) -> bool {
    version.as_deref().is_some_and(|v| !v.trim().is_empty())
}

/// Keeps the first `MAX_FINDINGS` vulnerabilities, in the order of a
/// location's findings; how many it left out.
fn keep_first(vulns: &mut Vec<TrivyVulnerability>, exploited: &HashSet<String>) -> usize {
    let known = |v: &TrivyVulnerability| exploited.contains(&v.vulnerability_id);
    vulns.sort_by(|a, b| {
        known(b)
            .cmp(&known(a))
            .then_with(|| severity(&b.severity).cmp(&severity(&a.severity)))
            .then_with(|| fixable(&b.fixed_version).cmp(&fixable(&a.fixed_version)))
            .then_with(|| a.vulnerability_id.cmp(&b.vulnerability_id))
    });
    vulns.dedup();
    let left_out = vulns.len().saturating_sub(MAX_FINDINGS);
    vulns.truncate(MAX_FINDINGS);
    left_out
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct Package {
    name: String,
    version: String,
}

#[derive(Debug, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct TrivyVulnerability {
    #[serde(rename = "VulnerabilityID")]
    vulnerability_id: String,
    pkg_name: String,
    /// Where the package is, in an image or a folder.
    pkg_path: Option<String>,
    installed_version: String,
    fixed_version: Option<String>,
    severity: String,
    title: Option<String>,
}

/// One location's report, and the scanner's version it names.
fn parse(
    json: impl io::Read,
    location: VulnLocation,
    exploited: Exploited,
) -> Result<(ScannedLocation, Option<String>), serde_json::Error> {
    let report: Report =
        EXPLOITED.sync_scope(exploited.clone(), || serde_json::from_reader(json))?;
    let mut packages = 0u32;
    let mut files = BTreeSet::new();
    let mut software = BTreeSet::new();
    let mut findings = Vec::new();
    let mut left_out = 0;
    let os = report.metadata.os.as_ref();
    if let Some(os) = os
        && let Some(found) = os_software(&os.family, &os.name)
    {
        software.insert(found);
    }
    let watch_packages = !matches!(location, VulnLocation::Project { .. });
    for result in report.results.unwrap_or_default() {
        let system = result.class == "os-pkgs";
        if result.class == "lang-pkgs" && matches!(location, VulnLocation::Project { .. }) {
            files.insert(result.target.clone());
        }
        for package in result.packages.unwrap_or_default() {
            packages = packages.saturating_add(1);
            if system
                && watch_packages
                && let Some(found) = package_software(&package.name, &package.version)
            {
                software.insert(found);
            }
        }
        let vulnerabilities = result.vulnerabilities.unwrap_or_default();
        left_out += vulnerabilities.left_out;
        for vuln in vulnerabilities.kept {
            let file = if system {
                None
            } else {
                vuln.pkg_path
                    .filter(|p| !p.is_empty())
                    .or_else(|| Some(result.target.clone()))
            };
            findings.push(VulnFinding {
                id: vuln.vulnerability_id,
                package: vuln.pkg_name,
                installed: vuln.installed_version,
                fixed: vuln.fixed_version.filter(|v| !v.trim().is_empty()),
                severity: severity(&vuln.severity),
                title: vuln
                    .title
                    .filter(|t| !t.trim().is_empty())
                    .map(|t| t.chars().take(MAX_TITLE).collect()),
                file,
            });
        }
    }
    // The exploited ones first, then the most severe and, of one severity,
    // those with a fix: a location past `MAX_FINDINGS` leaves out what can't
    // be fixed yet.
    findings.sort_by(|a, b| {
        exploited
            .contains(&b.id)
            .cmp(&exploited.contains(&a.id))
            .then_with(|| b.severity.cmp(&a.severity))
            .then_with(|| b.fixed.is_some().cmp(&a.fixed.is_some()))
            .then_with(|| a.id.cmp(&b.id))
    });
    findings.dedup();
    left_out += findings.len().saturating_sub(MAX_FINDINGS);
    findings.truncate(MAX_FINDINGS);
    let scanned = ScannedLocation {
        location,
        error: None,
        os: os.map(|os| format!("{} {}", os.family, os.name).trim().to_owned()),
        os_end_of_life: os.is_some_and(|os| os.eosl),
        packages,
        files: files.into_iter().collect(),
        containers: Vec::new(),
        software: software.into_iter().collect(),
        findings,
        left_out: u32::try_from(left_out).unwrap_or(u32::MAX),
    };
    Ok((scanned, report.trivy.and_then(|t| t.version)))
}

fn severity(name: &str) -> VulnSeverity {
    match name.to_ascii_uppercase().as_str() {
        "CRITICAL" => VulnSeverity::Critical,
        "HIGH" => VulnSeverity::High,
        "MEDIUM" => VulnSeverity::Medium,
        "LOW" => VulnSeverity::Low,
        _ => VulnSeverity::Unknown,
    }
}

// ---------------------------------------------------------------- end of life

fn software(product: &str, version: Option<String>) -> Option<InstalledSoftware> {
    version.map(|version| InstalledSoftware {
        product: product.to_owned(),
        version,
    })
}

/// The leading `1.2.3` of a version: without a Debian epoch (`2:`), a
/// revision or a suffix. None when it does not start with a number.
fn upstream_version(version: &str) -> Option<String> {
    let version = match version.split_once(':') {
        Some((epoch, rest)) if epoch.chars().all(|c| c.is_ascii_digit()) => rest,
        _ => version,
    };
    let end = version
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(version.len());
    let number = version[..end].trim_end_matches('.');
    (!number.is_empty() && number.starts_with(|c: char| c.is_ascii_digit()))
        .then(|| number.to_owned())
}

/// A distribution, by the family Trivy gives it, as endoflife.date names it.
fn os_software(family: &str, name: &str) -> Option<InstalledSoftware> {
    let product = match family {
        "debian" => "debian",
        "ubuntu" => "ubuntu",
        "alpine" => "alpine-linux",
        "redhat" => "rhel",
        "centos" => "centos",
        "rocky" => "rocky-linux",
        "alma" => "almalinux",
        "amazon" => "amazon-linux",
        "fedora" => "fedora",
        "oracle" => "oracle-linux",
        _ => return None,
    };
    software(product, upstream_version(name))
}

/// A runtime or a server among a system's packages: PHP, Node.js, Python,
/// nginx, Apache, PostgreSQL, MySQL, MariaDB or Redis.
fn package_software(name: &str, version: &str) -> Option<InstalledSoftware> {
    let name = name.to_ascii_lowercase();
    let product = if name == "nodejs" {
        "nodejs"
    } else if [
        "nginx",
        "nginx-core",
        "nginx-full",
        "nginx-light",
        "nginx-extras",
    ]
    .contains(&name.as_str())
    {
        "nginx"
    } else if ["apache2", "httpd"].contains(&name.as_str()) {
        "apache-http-server"
    } else if ["redis", "redis-server"].contains(&name.as_str()) {
        "redis"
    } else if name == "mariadb-server" || name.starts_with("mariadb-server-") {
        "mariadb"
    } else if name == "mysql-server"
        || name == "mysql-community-server"
        || name.starts_with("mysql-server-")
    {
        "mysql"
    } else if is_versioned(&name, "postgresql", &["", "-server"]) {
        "postgresql"
    } else if is_versioned(&name, "php", &["", "-common", "-cli", "-fpm"]) {
        "php"
    } else if is_versioned(&name, "python", &["", "-minimal"]) {
        "python"
    } else {
        return None;
    };
    software(product, upstream_version(version))
}

/// Whether `name` is `prefix`, a version maybe (`8.2`, `16`, or `-16`), then
/// one of the suffixes.
fn is_versioned(name: &str, prefix: &str, suffixes: &[&str]) -> bool {
    let Some(rest) = name.strip_prefix(prefix) else {
        return false;
    };
    let rest = rest
        .strip_prefix('-')
        .filter(|r| r.starts_with(|c: char| c.is_ascii_digit()))
        .unwrap_or(rest);
    let rest = rest.trim_start_matches(|c: char| c.is_ascii_digit() || c == '.');
    suffixes.contains(&rest)
}

/// A runtime or a server an official image holds, from its name and tag
/// (`php:8.1-fpm` is PHP 8.1): it is built from source there, not a package.
fn image_software(image: &str) -> Option<InstalledSoftware> {
    let image = image.split('@').next().unwrap_or(image);
    let last = image.rsplit('/').next().unwrap_or(image);
    let (name, tag) = last.split_once(':')?;
    let product = match name {
        "php" => "php",
        "node" => "nodejs",
        "python" => "python",
        "ruby" => "ruby",
        "golang" => "go",
        "nginx" => "nginx",
        "httpd" => "apache-http-server",
        "postgres" => "postgresql",
        "mysql" => "mysql",
        "mariadb" => "mariadb",
        "redis" => "redis",
        "mongo" => "mongodb",
        _ => return None,
    };
    software(product, upstream_version(tag))
}

#[cfg(test)]
mod tests;
