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
mod tests {
    use super::*;

    fn host() -> ScannedLocation {
        parse(
            include_str!("../fixtures/trivy-host.json").as_bytes(),
            VulnLocation::Host,
            Exploited::default(),
        )
        .unwrap()
        .0
    }

    #[test]
    fn reads_the_system_packages_of_a_server() {
        let (host, version) = parse(
            include_str!("../fixtures/trivy-host.json").as_bytes(),
            VulnLocation::Host,
            Exploited::default(),
        )
        .unwrap();
        assert_eq!(version.as_deref(), Some("0.77.0"));
        assert_eq!(host.os.as_deref(), Some("debian 11.11"));
        assert!(host.os_end_of_life);
        assert_eq!(host.packages, 6);
        assert!(host.files.is_empty());
        assert_eq!(host.error, None);
        assert_eq!(
            host.findings,
            vec![
                VulnFinding {
                    id: "CVE-2024-3094".into(),
                    package: "liblzma5".into(),
                    installed: "5.2.5-2.1~deb11u1".into(),
                    fixed: Some("5.2.5-2.1~deb11u2".into()),
                    severity: VulnSeverity::Critical,
                    title: Some("xz: malicious code in distributed source".into()),
                    file: None,
                },
                VulnFinding {
                    id: "CVE-2024-0727".into(),
                    package: "openssl".into(),
                    installed: "1.1.1w-0+deb11u1".into(),
                    fixed: None,
                    severity: VulnSeverity::Medium,
                    title: None,
                    file: None,
                },
                VulnFinding {
                    id: "CVE-2011-3374".into(),
                    package: "apt".into(),
                    installed: "2.2.4".into(),
                    fixed: None,
                    severity: VulnSeverity::Low,
                    title: Some("It was found that apt-key in apt, all versions, do not correctly validate gpg keys with the master keyring, leading to a potential man-in-the-middle attack.".into()),
                    file: None,
                },
            ]
        );
    }

    #[test]
    fn finds_the_software_whose_end_of_life_counts() {
        assert_eq!(
            host().software,
            vec![
                InstalledSoftware {
                    product: "debian".into(),
                    version: "11.11".into()
                },
                InstalledSoftware {
                    product: "nginx".into(),
                    version: "1.18.0".into()
                },
                InstalledSoftware {
                    product: "php".into(),
                    version: "7.4.33".into()
                },
            ]
        );
    }

    #[test]
    fn reads_the_libraries_of_an_image() {
        let image = VulnLocation::Image {
            image: "node:16-alpine".into(),
        };
        let (scanned, _) = parse(
            include_str!("../fixtures/trivy-image.json").as_bytes(),
            image.clone(),
            Exploited::default(),
        )
        .unwrap();
        assert_eq!(scanned.location, image);
        assert_eq!(scanned.os.as_deref(), Some("alpine 3.18.4"));
        assert!(!scanned.os_end_of_life);
        assert_eq!(scanned.packages, 3);
        let ip = scanned.findings.iter().find(|f| f.package == "ip").unwrap();
        assert_eq!(ip.severity, VulnSeverity::High);
        assert_eq!(
            ip.file.as_deref(),
            Some("usr/local/lib/node_modules/npm/node_modules/ip/package.json")
        );
        let ssl = scanned
            .findings
            .iter()
            .find(|f| f.package == "libssl3")
            .unwrap();
        assert_eq!(ssl.file, None);
        assert_eq!(
            scanned.software,
            vec![InstalledSoftware {
                product: "alpine-linux".into(),
                version: "3.18.4".into()
            }]
        );
    }

    #[test]
    fn reads_the_lockfiles_of_a_project() {
        let project = VulnLocation::Project {
            project_id: uuid::Uuid::nil(),
        };
        let (scanned, _) = parse(
            include_str!("../fixtures/trivy-project.json").as_bytes(),
            project,
            Exploited::default(),
        )
        .unwrap();
        assert_eq!(scanned.os, None);
        assert_eq!(
            scanned.files,
            vec![
                "composer.lock".to_owned(),
                "web/package-lock.json".to_owned()
            ]
        );
        assert_eq!(scanned.packages, 3);
        assert!(scanned.software.is_empty());
        let lodash = scanned
            .findings
            .iter()
            .find(|f| f.id == "CVE-2021-23337")
            .unwrap();
        assert_eq!(lodash.package, "lodash");
        assert_eq!(lodash.file.as_deref(), Some("web/package-lock.json"));
        assert_eq!(lodash.fixed.as_deref(), Some("4.17.21"));
        assert_eq!(scanned.findings[0].severity, VulnSeverity::Critical);
    }

    #[test]
    fn reads_a_report_without_results() {
        let (scanned, version) = parse(
            &br#"{"SchemaVersion":2,"Trivy":{"Version":"0.77.0"},"ArtifactName":"/host/srv/empty","Results":null}"#[..],
            VulnLocation::Host,
            Exploited::default(),
        )
        .unwrap();
        assert_eq!(version.as_deref(), Some("0.77.0"));
        assert_eq!(scanned.packages, 0);
        assert!(scanned.findings.is_empty());
        assert!(parse(&b"not json"[..], VulnLocation::Host, Exploited::default()).is_err());
    }

    #[test]
    fn keeps_what_trivy_says_went_wrong() {
        let stderr = "2026-12-14T14:50:09Z\tFATAL\tFatal error\trun error: init error: DB error: \
                      failed to download vulnerability DB\n\t* Get \"https://mirror.gcr.io/v2/\": \
                      network is unreachable\n\n";
        assert_eq!(
            clean_error(stderr),
            "Fatal error run error: init error: DB error: failed to download vulnerability DB * \
             Get \"https://mirror.gcr.io/v2/\": network is unreachable"
        );
        assert_eq!(clean_error(&"x".repeat(2_000)).len(), MAX_ERROR);
    }

    #[test]
    fn names_the_software_of_images() {
        let found = |image: &str| image_software(image).map(|s| (s.product, s.version));
        assert_eq!(found("php:8.1-fpm"), Some(("php".into(), "8.1".into())));
        assert_eq!(
            found("node:16-alpine"),
            Some(("nodejs".into(), "16".into()))
        );
        assert_eq!(
            found("docker.io/library/postgres:12.4@sha256:abc"),
            Some(("postgresql".into(), "12.4".into()))
        );
        assert_eq!(found("python:latest"), None);
        assert_eq!(found("nginx"), None);
        assert_eq!(found("ghcr.io/acme/shop:1.0"), None);
    }

    #[test]
    fn names_the_software_of_packages() {
        let found = |name: &str, version: &str| {
            package_software(name, version).map(|s| (s.product, s.version))
        };
        assert_eq!(
            found("php8.2-fpm", "8.2.7-1~deb12u1"),
            Some(("php".into(), "8.2.7".into()))
        );
        assert_eq!(
            found("php82", "8.2.13-r0"),
            Some(("php".into(), "8.2.13".into()))
        );
        assert_eq!(
            found("postgresql-16", "16.2-1.pgdg120+2"),
            Some(("postgresql".into(), "16.2".into()))
        );
        assert_eq!(
            found("redis-server", "5:7.0.15-1~deb12u1"),
            Some(("redis".into(), "7.0.15".into()))
        );
        assert_eq!(
            found("mariadb-server", "1:10.11.6-0+deb12u1"),
            Some(("mariadb".into(), "10.11.6".into()))
        );
        assert_eq!(
            found("python3.11-minimal", "3.11.2-6+deb12u2"),
            Some(("python".into(), "3.11.2".into()))
        );
        assert_eq!(
            found("python3", "3.9.18"),
            Some(("python".into(), "3.9.18".into()))
        );
        assert_eq!(found("python3-pip", "23.0.1+dfsg-1"), None);
        assert_eq!(found("python-is-python3", "3.11.2-1"), None);
        assert_eq!(found("php-pear", "1:1.10.13"), None);
        assert_eq!(found("phpmyadmin", "4:5.2.1"), None);
        assert_eq!(found("postgresql-common", "248"), None);
        assert_eq!(found("libnginx-mod-http-geoip", "1.18.0"), None);
    }

    #[test]
    fn keeps_the_upstream_part_of_a_version() {
        assert_eq!(upstream_version("2:8.2+93").as_deref(), Some("8.2"));
        assert_eq!(upstream_version("3.18.4").as_deref(), Some("3.18.4"));
        assert_eq!(upstream_version("12.").as_deref(), Some("12"));
        assert_eq!(upstream_version("bookworm"), None);
        assert_eq!(upstream_version(""), None);
    }

    #[test]
    fn leaves_the_least_severe_findings_out_of_a_scan_too_large() {
        let finding = |id: &str, severity| VulnFinding {
            id: id.into(),
            package: "pkg".into(),
            installed: "1.0".into(),
            fixed: None,
            severity,
            title: None,
            file: None,
        };
        let scan = |locations: Vec<(Vec<VulnFinding>, u32)>| VulnerabilityScan {
            scanned_at: "2026-12-14T03:00:00Z".parse().unwrap(),
            scanner_version: None,
            images_error: None,
            locations: locations
                .into_iter()
                .map(|(findings, left_out)| ScannedLocation {
                    error: None,
                    findings,
                    left_out,
                    ..failed(VulnLocation::Host, "")
                })
                .collect(),
        };
        let none = HashSet::new();
        let mut whole = scan(vec![
            (
                vec![
                    finding("CVE-1", VulnSeverity::Critical),
                    finding("CVE-2", VulnSeverity::Low),
                    finding("CVE-3", VulnSeverity::Low),
                ],
                // Left out already, past what the location keeps.
                8,
            ),
            (
                vec![
                    finding("CVE-4", VulnSeverity::High),
                    finding("CVE-5", VulnSeverity::Medium),
                    finding("CVE-6", VulnSeverity::Unknown),
                ],
                0,
            ),
            (vec![finding("CVE-7", VulnSeverity::Low)], 0),
        ]);
        let size = json_len(&whole);
        assert_eq!(fit(&mut whole, size, &none), 0);
        // The unknown and low ones go first, then the medium one.
        let fitted = scan(vec![
            (vec![finding("CVE-1", VulnSeverity::Critical)], 10),
            (vec![finding("CVE-4", VulnSeverity::High)], 2),
            (vec![], 1),
        ]);
        assert_eq!(fit(&mut whole, json_len(&fitted), &none), 5);
        assert_eq!(whole, fitted);

        // An exploited one goes after every other, whatever its severity.
        let exploited = HashSet::from(["CVE-2".to_owned(), "CVE-3".to_owned()]);
        let mut whole = scan(vec![
            (
                vec![
                    finding("CVE-2", VulnSeverity::Medium),
                    finding("CVE-3", VulnSeverity::Low),
                    finding("CVE-1", VulnSeverity::Critical),
                ],
                0,
            ),
            (vec![finding("CVE-4", VulnSeverity::High)], 0),
        ]);
        let fitted = scan(vec![
            (
                vec![
                    finding("CVE-2", VulnSeverity::Medium),
                    finding("CVE-3", VulnSeverity::Low),
                ],
                1,
            ),
            (vec![], 1),
        ]);
        assert_eq!(fit(&mut whole, json_len(&fitted), &exploited), 2);
        assert_eq!(whole, fitted);
        let fitted = scan(vec![
            (vec![finding("CVE-2", VulnSeverity::Medium)], 2),
            (vec![], 1),
        ]);
        assert_eq!(fit(&mut whole, json_len(&fitted), &exploited), 1);
        assert_eq!(whole, fitted);
    }

    #[test]
    fn runs_the_temporary_scanner_like_the_compose_service() {
        let compose = include_str!("../../../docker-compose.yml");
        assert!(
            compose.contains(&format!("image: {SCANNER_IMAGE}\n")),
            "the scanner's image differs from the `scanner` service of docker-compose.yml"
        );
        assert!(compose.contains("cpus: ${HINOKO_SCANNER_CPUS:-1}\n"));
        assert!(compose.contains("mem_limit: ${HINOKO_SCANNER_MEMORY:-1g}\n"));
        let spec = one_off_spec();
        assert_eq!(spec["Image"], SCANNER_IMAGE);
        assert_eq!(spec["HostConfig"]["NanoCpus"], 1_000_000_000);
        assert_eq!(spec["HostConfig"]["Memory"], 1 << 30);
        assert_eq!(
            spec["HostConfig"]["Binds"],
            serde_json::json!(["/:/host:ro", "/var/run/docker.sock:/var/run/docker.sock:ro"])
        );
        assert_eq!(spec["Labels"][ROLE_LABEL], ONE_OFF_ROLE);
    }

    #[test]
    fn leaves_the_temporary_scanner_out_of_the_images() {
        let images = vec![
            (SCANNER_IMAGE.to_owned(), vec![ONE_OFF_CONTAINER.to_owned()]),
            (
                "nginx:1.25".to_owned(),
                vec![ONE_OFF_CONTAINER.to_owned(), "web-1".to_owned()],
            ),
        ];
        assert_eq!(
            without_one_off(images),
            [("nginx:1.25".to_owned(), vec!["web-1".to_owned()])]
        );
    }

    #[test]
    fn a_scanner_that_cannot_start_fails_every_location() {
        let project = ScanProject {
            id: uuid::Uuid::nil(),
            path: "/srv/app".into(),
        };
        let scan = not_scanned(
            "2026-12-14T03:00:00Z".parse().unwrap(),
            std::slice::from_ref(&project),
            "pull failed",
        );
        assert_eq!(scan.images_error.as_deref(), Some("pull failed"));
        let locations: Vec<_> = scan.locations.iter().map(|l| &l.location).collect();
        assert_eq!(
            locations,
            [
                &VulnLocation::Host,
                &VulnLocation::Project {
                    project_id: project.id
                }
            ]
        );
        assert!(
            scan.locations
                .iter()
                .all(|l| l.error.as_deref() == Some("pull failed"))
        );
    }

    /// A Docker that records its calls and plays a temporary scanner.
    #[cfg(unix)]
    mod fake {
        use std::{
            convert::Infallible,
            sync::{Arc, Mutex},
        };

        use bytes::Bytes;
        use http_body_util::{BodyExt, Full};
        use hyper::{Request, Response, body::Incoming, server::conn::http1, service::service_fn};
        use hyper_util::rt::TokioIo;
        use tokio::net::UnixListener;

        use super::*;

        #[derive(Default)]
        pub struct Fake {
            /// `METHOD /path?query`, in order.
            pub calls: Mutex<Vec<String>>,
            /// The container named `hinoko-scanner-once`, and its labels.
            pub once: Mutex<Option<serde_json::Value>>,
            /// Starting a container fails.
            pub start_fails: bool,
        }

        pub fn docker(fake: Fake) -> (Docker, Arc<Fake>) {
            let dir =
                std::env::temp_dir().join(format!("hinoko-fake-scanner-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            let socket = dir.join("docker.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            let fake = Arc::new(fake);
            let kept = fake.clone();
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let fake = kept.clone();
                    let service = service_fn(move |request| answer(fake.clone(), request));
                    tokio::spawn(
                        http1::Builder::new().serve_connection(TokioIo::new(stream), service),
                    );
                }
            });
            (Docker::at(socket), fake)
        }

        fn json(status: u16, body: &str) -> Result<Response<Full<Bytes>>, Infallible> {
            Ok(Response::builder()
                .status(status)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(body.to_owned())))
                .unwrap())
        }

        async fn answer(
            fake: Arc<Fake>,
            request: Request<Incoming>,
        ) -> Result<Response<Full<Bytes>>, Infallible> {
            let path = request.uri().path().to_owned();
            let call = match request.uri().query() {
                Some(query) => format!("{} {path}?{query}", request.method()),
                None => format!("{} {path}", request.method()),
            };
            fake.calls.lock().unwrap().push(call.clone());
            let body = request.into_body().collect().await.unwrap().to_bytes();
            let once = fake.once.lock().unwrap().clone();
            match call.as_str() {
                "GET /containers/hinoko-scanner-once/json" => match once {
                    Some(labels) => json(
                        200,
                        &serde_json::json!({
                            "Id": "once1",
                            "State": {"Status": "running"},
                            "Config": {"Labels": labels},
                        })
                        .to_string(),
                    ),
                    None => json(404, r#"{"message":"no such container"}"#),
                },
                "POST /containers/create?name=hinoko-scanner-once" => {
                    let spec: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(spec, one_off_spec());
                    *fake.once.lock().unwrap() = Some(spec["Labels"].clone());
                    json(201, r#"{"Id":"once1"}"#)
                }
                "POST /containers/once1/start" if fake.start_fails => {
                    json(500, r#"{"message":"cannot mount /"}"#)
                }
                "POST /containers/once1/start" => json(204, ""),
                "DELETE /containers/once1?force=1&v=1" => {
                    *fake.once.lock().unwrap() = None;
                    json(204, "")
                }
                "GET /containers/json" => json(200, "[]"),
                _ if call.starts_with("GET /images/") => json(200, "{}"),
                _ => json(500, r#"{"message":"trivy is not there"}"#),
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_one_off_scan_removes_its_scanner_after_it() {
        let (docker, fake) = fake::docker(fake::Fake::default());
        let scanner = Scanner::new(docker, None);
        let scan = scanner.scan_once(&[], &Exploited::default()).await;
        // Trivy could not run: the location failed, the scanner is gone.
        assert!(scan.locations[0].error.is_some());
        assert!(fake.once.lock().unwrap().is_none());
        let calls = fake.calls.lock().unwrap().clone();
        let at = |call: &str| calls.iter().position(|c| c == call).unwrap();
        assert!(
            at("POST /containers/create?name=hinoko-scanner-once")
                < at("POST /containers/once1/start")
        );
        assert!(at("POST /containers/once1/exec") < at("DELETE /containers/once1?force=1&v=1"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_scanner_that_failed_to_start_is_removed_too() {
        let (docker, fake) = fake::docker(fake::Fake {
            start_fails: true,
            ..fake::Fake::default()
        });
        let scanner = Scanner::new(docker, None);
        let project = ScanProject {
            id: uuid::Uuid::nil(),
            path: "/srv/app".into(),
        };
        let scan = scanner.scan_once(&[project], &Exploited::default()).await;
        assert!(scan.images_error.is_some());
        assert_eq!(scan.locations.len(), 2);
        assert!(fake.once.lock().unwrap().is_none());
        let calls = fake.calls.lock().unwrap().clone();
        assert!(!calls.iter().any(|c| c.ends_with("/exec")));
        assert!(calls.contains(&"DELETE /containers/once1?force=1&v=1".to_owned()));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn removes_a_left_over_scanner_and_no_other_container() {
        let leftover = fake::Fake::default();
        *leftover.once.lock().unwrap() = Some(serde_json::json!({ ROLE_LABEL: ONE_OFF_ROLE }));
        let (docker, fake) = fake::docker(leftover);
        Scanner::new(docker, None).clean_up().await;
        assert!(fake.once.lock().unwrap().is_none());

        let someone_else = fake::Fake::default();
        *someone_else.once.lock().unwrap() = Some(serde_json::json!({}));
        let (docker, fake) = fake::docker(someone_else);
        let scanner = Scanner::new(docker, None);
        scanner.clean_up().await;
        let scan = scanner.scan_once(&[], &Exploited::default()).await;
        assert!(scan.images_error.is_some());
        assert!(
            !fake
                .calls
                .lock()
                .unwrap()
                .iter()
                .any(|c| c.starts_with("DELETE") || c.starts_with("POST /containers/create"))
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn scans_without_a_scanner_only_when_one_off() {
        let (docker, fake) = fake::docker(fake::Fake::default());
        let scanner = Arc::new(Scanner::new(docker, None));
        let refused = scanner.start(Vec::new(), false, Vec::new()).await;
        assert!(matches!(
            refused,
            AgentReply::Error {
                code: AgentError::NoScanner,
                ..
            }
        ));
        assert!(fake.once.lock().unwrap().is_none());
        assert!(matches!(
            scanner.start(Vec::new(), true, Vec::new()).await,
            AgentReply::ScanStarted
        ));
        assert!(scanner.scanning.load(Ordering::SeqCst));
    }

    #[test]
    fn caps_the_report() {
        let mut out = Capped::new(tokio::io::sink(), 4);
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert!(matches!(
            Pin::new(&mut out).poll_write(&mut cx, b"xxxx"),
            Poll::Ready(Ok(4))
        ));
        assert!(matches!(
            Pin::new(&mut out).poll_write(&mut cx, b"y"),
            Poll::Ready(Err(_))
        ));
    }

    /// A host's report: the kernel's packages alone print tens of thousands
    /// of findings with no fix, past what one location keeps.
    fn many_findings(count: usize) -> Vec<u8> {
        let mut vulns: Vec<serde_json::Value> = (0..count)
            .map(|n| {
                serde_json::json!({
                    "VulnerabilityID": format!("CVE-2026-{n:06}"),
                    "PkgName": "linux-libc-dev",
                    "InstalledVersion": "7.0.0-48",
                    "Severity": "LOW",
                    "Description": "x".repeat(2_000),
                })
            })
            .collect();
        vulns.push(serde_json::json!({
            "VulnerabilityID": "CVE-2026-999999",
            "PkgName": "perl",
            "InstalledVersion": "5.40.1-7ubuntu0.5",
            "FixedVersion": "5.40.1-7ubuntu0.6",
            "Severity": "CRITICAL",
        }));
        vulns.push(serde_json::json!({
            "VulnerabilityID": "CVE-2026-999998",
            "PkgName": "wget",
            "InstalledVersion": "1.25.0-2ubuntu4.4",
            "FixedVersion": "1.25.0-2ubuntu4.5",
            "Severity": "LOW",
        }));
        serde_json::to_vec(&serde_json::json!({
            "Metadata": { "OS": { "Family": "ubuntu", "Name": "26.04" } },
            "Results": [{
                "Target": "host (ubuntu 26.04)",
                "Class": "os-pkgs",
                "Vulnerabilities": vulns,
            }],
        }))
        .unwrap()
    }

    #[test]
    fn keeps_the_most_severe_findings_of_a_large_report() {
        let report = many_findings(3 * MAX_FINDINGS);
        let (host, _) = parse(&report[..], VulnLocation::Host, Exploited::default()).unwrap();
        assert_eq!(host.findings.len(), MAX_FINDINGS);
        assert_eq!(host.left_out as usize, 2 * MAX_FINDINGS + 2);
        assert_eq!(host.findings[0].id, "CVE-2026-999999");
        assert_eq!(host.findings[0].severity, VulnSeverity::Critical);
        // Of one severity, a fix comes before the rest.
        assert_eq!(host.findings[1].id, "CVE-2026-999998");
        assert_eq!(host.findings[2].id, "CVE-2026-000000");
        assert_eq!(host.os.as_deref(), Some("ubuntu 26.04"));
    }

    #[test]
    fn keeps_the_exploited_findings_of_a_large_report() {
        // One the first cut would leave out, and one read after it.
        let ids = [MAX_FINDINGS + 1, 3 * MAX_FINDINGS - 1].map(|n| format!("CVE-2026-{n:06}"));
        let mut exploited = HashSet::from(ids.clone());
        exploited.insert("CVE-2020-0001".to_owned());
        let report = many_findings(3 * MAX_FINDINGS);
        let (host, _) = parse(&report[..], VulnLocation::Host, Arc::new(exploited)).unwrap();
        assert_eq!(host.findings.len(), MAX_FINDINGS);
        assert_eq!(host.left_out as usize, 2 * MAX_FINDINGS + 2);
        let first: Vec<&str> = host.findings[..4].iter().map(|f| f.id.as_str()).collect();
        assert_eq!(
            first,
            [
                ids[0].as_str(),
                ids[1].as_str(),
                "CVE-2026-999999",
                "CVE-2026-999998"
            ]
        );
        assert_eq!(host.findings[0].severity, VulnSeverity::Low);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn reads_a_report_as_it_comes() {
        let report = many_findings(10);
        let (mut writer, reader) = tokio::io::duplex(64);
        let runtime = tokio::runtime::Handle::current();
        let parser = tokio::task::spawn_blocking(move || {
            parse(
                io::BufReader::new(Blocking { reader, runtime }),
                VulnLocation::Host,
                Exploited::default(),
            )
        });
        let mut out = Capped::new(&mut writer, report.len());
        tokio::io::AsyncWriteExt::write_all(&mut out, &report)
            .await
            .unwrap();
        drop(writer);
        let (host, _) = parser.await.unwrap().unwrap();
        assert_eq!(host.findings.len(), 12);
        assert_eq!(host.left_out, 0);
    }
}
