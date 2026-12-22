//! Wire types shared by the hub, the agents and the web client.
//!
//! TypeScript bindings are generated into `web/src/api/types` by
//! `cargo test -p hinoko-protocol`.

use serde::{Deserialize, Serialize};
use ts_rs::TS;
use uuid::Uuid;

pub mod ai;
pub mod attacks;
pub mod bans;
pub mod databases;
pub mod paths;
pub mod refs;
pub mod resources;
pub mod security;
mod timestamp;
pub mod two_factor;
pub mod usage;
pub mod vulnerabilities;
pub mod workspaces;

pub use ai::*;
pub use attacks::*;
pub use bans::*;
pub use databases::*;
pub use resources::*;
pub use security::*;
pub use timestamp::*;
pub use two_factor::*;
pub use usage::*;
pub use vulnerabilities::*;
pub use workspaces::*;

/// Interval between two metric samples sent by an agent, in seconds.
pub const SAMPLE_INTERVAL_SECS: u64 = 5;

/// Most container logs followed at once on one server.
pub const MAX_LOG_STREAMS: usize = 16;

/// Most lines of a container's log read back before following it.
pub const MAX_LOG_TAIL: u32 = 5_000;

/// Longest output of a deployment kept, in bytes: the hub stores none past
/// it, and an agent stops sending it once past it.
pub const MAX_DEPLOYMENT_LOG: usize = 512 * 1024;

/// Static facts an agent reports once, right after connecting.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AgentHello {
    /// Stable, human-chosen server name (unique per hub).
    pub name: String,
    pub hostname: String,
    pub os: String,
    pub ip: Option<String>,
    pub cpu_cores: u32,
    #[ts(type = "number")]
    pub memory_total: u64,
    #[ts(type = "number")]
    pub disk_total: u64,
    pub agent_version: String,
    /// The hinoko checkout on this server, when the agent runs from it: the
    /// hub follows it as the built-in hinoko project.
    #[serde(default)]
    pub install_dir: Option<String>,
    /// The Compose project this agent's own container belongs to: the
    /// containers of that project are the built-in project's, wherever
    /// Compose ran from. Counts like `install_dir`.
    #[serde(default)]
    pub compose_project: Option<String>,
    /// The key this agent wrote in the volume it shares with its hub: when the
    /// hub reads the same one there, the agent runs next to it, and only then
    /// does `install_dir` count.
    #[serde(default)]
    pub local_key: Option<String>,
    /// The agent puts hinoko's sign-in in front of protected routes
    /// (`ProxyRoute::gate`): a hub sends them only to an agent that says so,
    /// since an older one would serve them to anyone.
    #[serde(default)]
    pub gate: bool,
    /// The agent serves protected routes inside the hub's tunnel
    /// (`RouteGate::tunnel`): an older one keeps them closed.
    #[serde(default)]
    pub tunnel: bool,
    /// The agent routes domains to containers (`ProxyRoute::container`): a
    /// hub sends such routes only to an agent that says so, since an older
    /// one would send them to a port of the server.
    #[serde(default)]
    pub containers: bool,
    /// The agent reports projects that are plain folders, without git
    /// (`ProjectReport::folder`), and answers `AgentRequest::InspectFolder`:
    /// a hub sends that only to an agent that says so.
    #[serde(default)]
    pub folders: bool,
    /// The agent can log the requests its proxy serves
    /// (`ProxyConfig::access_log`): an older one ignores the setting.
    #[serde(default)]
    pub access_log: bool,
    /// The agent sets a route's response headers (`ProxyRoute::headers`): an
    /// older one serves the route without them.
    #[serde(default)]
    pub headers: bool,
    /// The agent measures containers (`AgentRequest::ContainerStats`), deletes
    /// them (`RemoveContainer`), prunes images (`PruneImages`) and opens a
    /// shell in a container (`HubMessage::TerminalOpen::container`): a hub
    /// asks none of that of an older one, which would open a shell on the
    /// server instead of in the container.
    #[serde(default)]
    pub container_tools: bool,
    /// The gate of the agent lets requests with a project's access token
    /// through (`GATE_TOKEN_HEADER`): an older one refuses them.
    #[serde(default)]
    pub gate_tokens: bool,
    /// The agent applies a route's allowed addresses and request size limit
    /// (`ProxyRoute::allowed`, `ProxyRoute::max_request_mb`): an older one
    /// would serve the route to anyone, so it gets the name closed instead
    /// (`ProxyPublication::LimitsUnsupported`).
    #[serde(default)]
    pub limits: bool,
    /// The agent sends its server's security checklist and answers
    /// `AgentRequest::Security`: a hub asks only an agent that says so.
    #[serde(default)]
    pub security: bool,
    /// The agent answers a route's redirect (`ProxyRoute::redirect`): an
    /// older one would send its requests to port 0, so it gets no such route
    /// (`ProxyPublication::RedirectUnsupported`).
    #[serde(default)]
    pub redirects: bool,
    /// The agent sends a backup's file in chunks (`AgentRequest::ReadBackup`)
    /// and dumps the hub's database (`AgentRequest::DumpHub`): a hub asks
    /// only an agent that says so.
    #[serde(default)]
    pub backup_files: bool,
    /// The agent counts the requests its proxy serves for each route
    /// (`ProxyConfig::traffic`, `AgentMessage::ProxyTraffic`) and reads the
    /// most asked paths of the access log (`AgentRequest::ProxyTop`): a hub
    /// asks that only of an agent that says so.
    #[serde(default)]
    pub traffic: bool,
    /// The agent runs vulnerability scans in the server's scanner
    /// (`AgentRequest::ScanVulnerabilities`) and tells how the scanner is
    /// (`AgentMessage::Scanner`): a hub asks only an agent that says so.
    #[serde(default)]
    pub vulnerabilities: bool,
    /// On a server without a scanner, the agent runs a scan in a temporary
    /// scanner when asked (`AgentRequest::ScanVulnerabilities::one_off`):
    /// the web offers that only for an agent that says so.
    #[serde(default)]
    pub one_off_scans: bool,
    /// The agent finds which program holds each socket only every few
    /// minutes, and at once when told the network is shown
    /// (`HubMessage::NetworkShown`): a hub sends that only to an agent that
    /// says so. An older one finds them every 30 seconds.
    #[serde(default)]
    pub network_on_demand: bool,
    /// The agent applies banned addresses at its server's firewall
    /// (`AgentRequest::Bans`) and proxy (`ProxyConfig::banned`): a hub sends
    /// them only to an agent that says so.
    #[serde(default)]
    pub bans: bool,
    /// The agent opens terminals (`HINOKO_AGENT_TERMINAL`, on by default):
    /// when it says not, it refuses every one. An older agent does not say
    /// and counts as enabled.
    #[serde(default = "enabled")]
    pub terminal: bool,
    /// The agent runs AI workspaces (`AgentRequest::CreateWorkspace` and the
    /// other workspace requests, `HubMessage::TerminalOpen::attach`): a hub
    /// asks that only of an agent that says so.
    #[serde(default)]
    pub workspaces: bool,
    /// The agent browses its projects' databases (`AgentRequest::Databases`,
    /// `AgentRequest::Database`): false when `HINOKO_AGENT_DATABASES` turns
    /// that off, and it refuses every such request; none from an older
    /// agent, which knows none of them.
    #[serde(default)]
    pub databases: Option<bool>,
}

/// The default of the settings that are on unless a message says otherwise.
fn enabled() -> bool {
    true
}

/// One measurement of a server's resources.
#[derive(Debug, Clone, Default, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct MetricSample {
    pub ts: Timestamp,
    /// Global CPU usage, 0–100.
    pub cpu: f32,
    #[ts(type = "number")]
    pub mem_used: u64,
    #[ts(type = "number")]
    pub disk_used: u64,
    /// Received bytes per second.
    #[ts(type = "number")]
    pub net_rx: u64,
    /// Sent bytes per second.
    #[ts(type = "number")]
    pub net_tx: u64,
    #[ts(type = "number")]
    pub uptime_secs: u64,
    /// Load average over 1, 5 and 15 minutes. None from an older agent, like
    /// every field below, or when the system does not tell.
    #[serde(default)]
    pub load1: Option<f32>,
    #[serde(default)]
    pub load5: Option<f32>,
    #[serde(default)]
    pub load15: Option<f32>,
    /// Share of CPU time the hypervisor gave to other machines since the
    /// previous sample, 0–100.
    #[serde(default)]
    pub steal: Option<f32>,
    /// Share of CPU time spent idle waiting for the disk since the previous
    /// sample, 0–100.
    #[serde(default)]
    pub iowait: Option<f32>,
    #[serde(default)]
    #[ts(type = "number | null")]
    pub swap_used: Option<u64>,
    /// 0 when the server has no swap.
    #[serde(default)]
    #[ts(type = "number | null")]
    pub swap_total: Option<u64>,
}

/// Messages an agent sends to the hub over its WebSocket.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentMessage {
    Hello(AgentHello),
    Metrics(MetricSample),
    /// The watched projects whose state changed since the agent last
    /// reported them, sent after a scan: every one after the agent connects
    /// or the list changes. An older agent reports every project each time.
    Projects {
        projects: Vec<ProjectReport>,
        /// Other watched projects the agent checked and found unchanged, told
        /// now and then rather than after every scan.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        checked: Vec<Uuid>,
    },
    /// The server's addresses and listening ports, sent on connect and when they change.
    Network(NetworkFacts),
    /// The server's security checklist, sent on connect and every hour.
    Security(SecurityReport),
    /// The server's inodes and Docker's disk use, sent on connect and every hour.
    Disk(DiskReport),
    /// Whether the server's vulnerability scanner runs and scans, sent on
    /// connect and when it changes.
    Scanner(ScannerStatus),
    /// What a vulnerability scan found, sent once it ends.
    Vulnerabilities(VulnerabilityScan),
    /// Processes the kernel killed for lack of memory since the agent last told.
    OomKills {
        kills: Vec<OomKill>,
    },
    /// Attempts to get into the server since the agent last told: SSH, and
    /// what its reverse proxy saw. At most `MAX_ATTACK_EVENTS`.
    Attacks {
        events: Vec<AttackEvent>,
    },
    /// Where the agent reads the server's SSH attempts from, sent on connect
    /// and when it changes.
    AttackSources {
        ssh: SshLog,
    },
    /// What the running containers used, every `USAGE_INTERVAL_SECS`.
    Usage(UsageReport),
    /// The disk each project takes, sent on connect and every hour.
    ProjectDisk(ProjectDiskReport),
    /// Output of a running deployment's commands, in arrival order.
    DeployLog {
        deployment: Uuid,
        text: String,
    },
    /// Where a running backup or restore of `backup` stands.
    BackupProgress {
        backup: Uuid,
        step: BackupStep,
        done: u64,
        total: u64,
    },
    /// More lines of a container log followed with `AgentRequest::FollowLogs`.
    Logs {
        stream: u64,
        lines: Vec<LogLine>,
    },
    /// A followed container log has no more lines.
    LogsEnded {
        stream: u64,
        reason: LogsEnd,
    },
    /// Containers restarted by their restart policy since the agent last told.
    ContainerRestarts {
        restarts: Vec<AutoRestart>,
    },
    /// `AgentRequest::Containers` answers differently now: the server's
    /// containers changed (Docker said so), or the agent started or stopped
    /// following Docker's events, so the list it gives is live or no longer.
    ContainersChanged,
    /// Answer to the hub's request `id`. Build it with `AgentMessage::reply`
    /// and read it with `AgentReply::with_error`.
    Reply {
        id: u64,
        reply: AgentReply,
        /// The code of an `AgentReply::Error` that older hubs don't know:
        /// `reply` then holds its fallback (`AgentError::fallback`), which
        /// they read instead. A code this hub doesn't know is ignored.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "known_error"
        )]
        error: Option<AgentError>,
    },
    /// The reverse proxy changed by itself (it stopped, or came back) since
    /// the agent last said how it is. `seq` orders it with the replies to
    /// `AgentRequest::Proxy`: the higher, the newer.
    ProxyStatus {
        seq: u64,
        status: ProxyStatus,
    },
    /// What the reverse proxy served for each route since the last count,
    /// sent every minute while the hub asks for it (`ProxyConfig::traffic`).
    /// `minute` is when that count began, to the minute; routes that served
    /// nothing are left out.
    ProxyTraffic {
        minute: Timestamp,
        routes: Vec<RouteTraffic>,
    },
    /// Whether the reverse proxy's traffic is counted, sent when that changes
    /// while the hub asks for it (`ProxyConfig::traffic`): since when Caddy's
    /// counters cannot be read, or none once they can again. Counting is on
    /// at the start of a connection.
    ProxyCounting {
        stopped_since: Option<Timestamp>,
    },
    /// The shell of a terminal the hub opened is running.
    TerminalOpened {
        session: Uuid,
    },
    /// What a terminal's shell printed, as raw bytes. Counts against the
    /// terminal's window (see [`TERMINAL_WINDOW`]).
    TerminalOutput {
        session: Uuid,
        #[serde(with = "base64_bytes")]
        data: Vec<u8>,
    },
    /// A terminal's shell ended (`exit_code` is none when it was killed by a
    /// signal), or could not start (`error`). Nothing follows.
    TerminalExit {
        session: Uuid,
        exit_code: Option<i32>,
        error: Option<String>,
    },
    /// A question of the sign-in gate (see `GateQuery`), answered with
    /// `HubMessage::Gate` and the same `id`.
    Gate {
        id: u64,
        query: GateQuery,
    },
}

/// What the sign-in gate of a server's reverse proxy asks the hub about a
/// visitor of a protected domain (`ProxyRoute::gate`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GateQuery {
    /// Whether the token of the visitor's gate cookie lets them in on `host`.
    Check { host: String, token: String },
    /// Whether an access token of the project, sent in `GATE_TOKEN_HEADER`,
    /// lets a request in on `host`. Allowed, the username is `token:` and the
    /// token's name.
    Token { host: String, token: String },
    /// The visitor came back from signing in with a code on `host`'s callback
    /// path (`GATE_CALLBACK`): a gate session for that domain, if it holds.
    Redeem {
        host: String,
        code: String,
        /// The visitor's address and `User-Agent`, for the sign-in journal.
        client: Option<String>,
        user_agent: Option<String>,
    },
}

/// The hub's answer to a `GateQuery`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GateAnswer {
    /// The visitor is signed in, as `username`.
    Allowed { username: String },
    /// No valid gate session, or a code that does not hold.
    Denied,
    /// A new gate session: the cookie's `token`, valid `max_age_secs`, and
    /// where to go back to on the domain (a path, with its query).
    Redeemed {
        token: String,
        max_age_secs: u64,
        path: String,
    },
}

/// Where a protected domain's proxy answers for the gate, never the app.
pub const GATE_PREFIX: &str = "/.hinoko/";
/// Where the hub sends a visitor back with a code, on the protected domain.
pub const GATE_CALLBACK: &str = "/.hinoko/callback";
/// The cookie holding a protected domain's gate session (host-only, `Secure`).
pub const GATE_COOKIE: &str = "__Host-hinoko-gate";
/// The header the proxy gives the app with the signed-in username.
pub const GATE_USER_HEADER: &str = "X-Hinoko-User";
/// The header a script sends a project's access token in, to get through
/// the gate without signing in; the proxy removes it before the app.
pub const GATE_TOKEN_HEADER: &str = "X-Hinoko-Token";
/// How a project's access token starts: `hk_` and 64 lowercase hex digits.
pub const GATE_TOKEN_PREFIX: &str = "hk_";

/// Output messages of a terminal the agent sends ahead of the hub's
/// `TerminalAck`s: once that many wait, it stops reading the shell's output,
/// so a flood or a slow browser holds the shell back instead of filling memory.
pub const TERMINAL_WINDOW: usize = 16;

/// Messages the hub sends to an agent over its WebSocket.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HubMessage {
    /// The projects the agent scans and reports on; replaces the previous list.
    Watch {
        projects: Vec<WatchedProject>,
    },
    /// A request the agent answers with `AgentMessage::Reply` and the same `id`.
    Request {
        id: u64,
        request: AgentRequest,
    },
    /// Stops following a container log (`AgentRequest::FollowLogs`).
    StopLogs {
        stream: u64,
    },
    /// Opens a terminal: a root shell on the server in a terminal of `cols` ×
    /// `rows`. The agent answers `TerminalOpened`, or `TerminalExit` with an error.
    TerminalOpen {
        session: Uuid,
        cols: u16,
        rows: u16,
        /// A shell in this running container (a name or an id), as its
        /// default user, instead of the server's root shell. Only for an agent
        /// that announces `AgentHello::container_tools`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        container: Option<String>,
        /// With `container`, the AI workspace's tmux session to attach to,
        /// started when missing, instead of a shell. Only for an agent that
        /// announces `AgentHello::workspaces`: an older one would open a shell.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attach: Option<WorkspaceSession>,
    },
    /// Keystrokes for a terminal's shell, as raw bytes.
    TerminalInput {
        session: Uuid,
        #[serde(with = "base64_bytes")]
        data: Vec<u8>,
    },
    TerminalResize {
        session: Uuid,
        cols: u16,
        rows: u16,
    },
    /// The browser took one more `TerminalOutput`: the agent may send another.
    TerminalAck {
        session: Uuid,
    },
    /// Ends a terminal: the agent hangs up its shell, then kills it.
    TerminalClose {
        session: Uuid,
    },
    /// The answer to the agent's `AgentMessage::Gate` of the same `id`.
    Gate {
        id: u64,
        answer: GateAnswer,
    },
    /// Someone shows the server's network: the agent finds again which
    /// program holds each socket, at most every 30 seconds while it is shown.
    /// Sent with each request of the page; only to an agent that announces
    /// `AgentHello::network_on_demand`.
    NetworkShown,
}

/// Raw bytes as a base64 string, for the binary data of JSON messages.
mod base64_bytes {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(deserializer)?;
        STANDARD.decode(text).map_err(D::Error::custom)
    }
}

/// A project the agent keeps an eye on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchedProject {
    pub id: Uuid,
    /// Absolute path on the server.
    pub path: String,
    #[serde(default)]
    pub track: ProjectTrack,
}

/// How a project follows its repository's remote.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum ProjectTrack {
    /// The checked-out branch, compared with its counterpart on `origin`.
    #[default]
    Branch,
    /// Releases: the newest tag matching `pattern` (`*` and `?` wildcards),
    /// in version order (see [`refs`]).
    Release {
        pattern: String,
        /// Skip pre-releases (`v2.0.0-rc.1`).
        stable_only: bool,
    },
}

/// What to check out in a project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum CheckoutTarget {
    /// A branch of `origin` (created locally if needed).
    Branch { name: String },
    /// A tag, as a detached HEAD.
    Tag { name: String },
}

/// The branches and tags of a project's `origin` remote.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct RemoteRefs {
    /// Alphabetical.
    pub branches: Vec<String>,
    /// Newest version first.
    pub tags: Vec<String>,
    /// Why the remote could not be read: the branches and tags are then the
    /// ones the repository knows (its local and remote-tracking branches).
    #[serde(default)]
    pub remote_error: Option<FetchError>,
}

/// What the hub can ask an agent. Paths are absolute paths on the server.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AgentRequest {
    /// The folders inside `path`.
    ListDir { path: String },
    /// The git repository at `path`, if there is one.
    InspectRepo { path: String },
    /// The folder at `path`: a git repository, or else a plain folder;
    /// answered with `AgentReply::Folder`. Only for an agent that announces
    /// `AgentHello::folders`.
    InspectFolder { path: String },
    /// Clones `url` into `path`, which must not exist yet.
    Clone { url: String, path: String },
    /// The last `limit` commits of the repository at `path`.
    Log { path: String, limit: u32 },
    /// The branches and tags of the repository's `origin` remote.
    Refs { path: String },
    /// Fetches from `origin` now, then reports the repository.
    Fetch {
        path: String,
        project: Uuid,
        track: ProjectTrack,
    },
    /// Switches the repository to a branch or a tag (refused with local changes).
    Checkout {
        path: String,
        project: Uuid,
        target: CheckoutTarget,
        track: ProjectTrack,
    },
    /// Runs `commands` one after the other in the folder at `path`, as root on
    /// the server, streaming their output as `DeployLog`; stops at the first
    /// that fails. Refused with `AgentError::DeployRunning`, as are `Checkout`
    /// and `Restore`, while an earlier one of them still runs in the folder.
    Deploy {
        deployment: Uuid,
        path: String,
        commands: Vec<String>,
    },
    /// Archives the folder at `path` into the agent's backup folder, with the
    /// named volumes of its Compose project when `stack` is set and Docker is
    /// there; reports progress as `BackupProgress`.
    Backup {
        backup: Uuid,
        project: Uuid,
        path: String,
        stack: bool,
    },
    /// Puts the folder at `path` back as it is in `archive`. With `stack`, also
    /// its volumes, the folder's running containers stopped meanwhile.
    Restore {
        backup: Uuid,
        path: String,
        archive: String,
        stack: bool,
    },
    /// Deletes `archive`, a backup of this agent.
    DeleteBackup { archive: String },
    /// Up to `length` bytes of `archive`, a backup of this agent, from
    /// `offset`; answered with `BackupChunk`. Only for an agent that announces
    /// `AgentHello::backup_files`, like the next one.
    ReadBackup {
        archive: String,
        offset: u64,
        length: u32,
    },
    /// Dumps the hub's database with `pg_dump` in a custom-format file of the
    /// agent's backup folder, checked with `pg_restore --list`: run in the
    /// container of Compose service `service` of the agent's own Compose
    /// project, as Postgres role `user`, of database `database`. Answered with
    /// `Dumped`; a failed dump leaves no file.
    DumpHub {
        backup: Uuid,
        service: String,
        user: String,
        database: String,
    },
    /// The server's Docker containers, stopped ones included.
    Containers,
    /// Starts, stops or restarts a container, given by name or id.
    Container {
        container: String,
        action: ContainerAction,
    },
    /// CPU and memory of every running container; answered with
    /// `ContainerStats`. Only for an agent with `AgentHello::container_tools`,
    /// like the next two.
    ContainerStats,
    /// Deletes a container that does not run, given by name or id, keeping
    /// its volumes; refused with `AgentError::ContainerRunning` while it runs.
    /// Answered with `Deleted`.
    RemoveContainer { container: String },
    /// Deletes every image no container uses, stopped ones included; answered
    /// with `ImagesPruned`.
    PruneImages,
    /// Follows a container's log: its last `tail` lines (written after
    /// `since`, when given), then the new ones as they come, as
    /// `AgentMessage::Logs`, until `HubMessage::StopLogs` or the end of the
    /// log (`AgentMessage::LogsEnded`). Answered with `Following` once Docker
    /// sends the log.
    FollowLogs {
        stream: u64,
        container: String,
        tail: u32,
        since: Option<Timestamp>,
    },
    /// Makes the server's reverse proxy what `config` says: started,
    /// reloaded with its routes, or removed. The whole desired state each
    /// time, so sending it again changes nothing. Applied in the order sent.
    Proxy { config: ProxyConfig },
    /// Checks the server's security now; answered with `AgentReply::Security`.
    /// Only for an agent that announces `AgentHello::security`.
    Security,
    /// The paths and clients asked most often of the route `hostname`, from
    /// the last lines of the proxy's access log; answered with
    /// `AgentReply::ProxyTop`. Only for an agent that announces
    /// `AgentHello::traffic`.
    ProxyTop { hostname: String },
    /// Makes the server's firewall drop the packets of `bans`, each until
    /// its end, and of no other address: the whole list each time. Applied
    /// in the order sent; answered with `AgentReply::Bans`. Only for an agent
    /// that announces `AgentHello::bans`.
    Bans { bans: Vec<BannedAddress> },
    /// Starts a vulnerability scan of the server's system packages, the
    /// images its running containers use and these projects' folders, in its
    /// scanner; answered with `ScanStarted` (also when one runs already), its
    /// findings sent as `AgentMessage::Vulnerabilities` once it ends. When
    /// no scanner runs, refused with `AgentError::NoScanner`, unless
    /// `one_off`: the agent then starts a temporary scanner, scans in it and
    /// removes it. Only for an agent that announces
    /// `AgentHello::vulnerabilities`, and `one_off` for one that announces
    /// `AgentHello::one_off_scans`: an older agent ignores it.
    ScanVulnerabilities {
        projects: Vec<ScanProject>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        one_off: bool,
        /// The vulnerabilities known to be exploited (CISA's catalog): the
        /// agent leaves their findings out last. Empty from an older hub, or
        /// one that has no catalog yet; an older agent ignores it.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        exploited: Vec<String>,
    },
    /// Makes the AI workspace `workspace`: its folder, its container, and the
    /// clone of `spec.url` on a new branch `spec.branch`, made in the
    /// container. Answered with `Workspace`; a failure leaves nothing. Only
    /// for an agent that announces `AgentHello::workspaces`, like every
    /// workspace request.
    CreateWorkspace {
        workspace: Uuid,
        spec: Box<WorkspaceSpec>,
    },
    /// Starts the workspace's container, made again from `spec` when it was
    /// removed. Answered with `Workspace`.
    StartWorkspace {
        workspace: Uuid,
        spec: Box<WorkspaceSpec>,
    },
    /// Stops the workspace's container, its tmux sessions with it. Answered
    /// with `Workspace`.
    StopWorkspace { workspace: Uuid },
    /// Removes the workspace's container, and its folder when `delete_files`.
    /// Answered with `Deleted`, also when there was nothing left. The only
    /// request that deletes a workspace's folder: the hub sends one for each
    /// workspace it deleted, when the agent connects if it was offline.
    RemoveWorkspace {
        workspace: Uuid,
        #[serde(default)]
        delete_files: bool,
    },
    /// The workspaces of the server, after removing the containers of those
    /// not in `keep`, the hub's whole list. Their folders stay, whatever the
    /// list leaves out. Answered with `Workspaces`.
    Workspaces { keep: Vec<Uuid> },
    /// `git status` of the workspace's clone; answered with `WorkspaceStatus`.
    WorkspaceStatus { workspace: Uuid },
    /// The changes of the workspace's clone since its last commit; answered
    /// with `WorkspaceDiff`.
    WorkspaceDiff { workspace: Uuid },
    /// Commits every change of the workspace's clone with `message`, as the
    /// container's author; answered with `WorkspaceStatus`.
    WorkspaceCommit { workspace: Uuid, message: String },
    /// Pushes the workspace's `branch` to the same name on `origin`, never
    /// forced; answered with `WorkspaceStatus`.
    WorkspacePush { workspace: Uuid, branch: String },
    /// The databases of the project at `path`: the servers of `containers`,
    /// its containers whose image is a database's, and the SQLite files of
    /// its folder; answered with `Databases`. Only for an agent that
    /// announces `AgentHello::databases`, like the next one; refused with
    /// `AgentError::DatabasesOff` when it is off.
    Databases {
        path: String,
        containers: Vec<DatabaseContainer>,
    },
    /// Reads a database of the project at `path`, read-only: `login`, when
    /// given, signs in to a server in place of its container's environment;
    /// `database` is the server's database to connect to. Answered with
    /// `Database`.
    Database {
        path: String,
        location: DatabaseLocation,
        login: Option<DatabaseLogin>,
        database: Option<String>,
        ask: DatabaseAsk,
    },
}

impl AgentMessage {
    /// The answer to the hub's request `id`. An error whose code older hubs
    /// don't know goes with its fallback, see `AgentMessage::Reply::error`.
    pub fn reply(id: u64, mut reply: AgentReply) -> Self {
        let mut error = None;
        if let AgentReply::Error { code, .. } = &mut reply {
            let fallback = code.fallback();
            if fallback != *code {
                error = Some(*code);
                *code = fallback;
            }
        }
        Self::Reply { id, reply, error }
    }
}

/// An `AgentError` from its name, none when this version doesn't know it.
fn known_error<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Option<AgentError>, D::Error> {
    use serde::de::IntoDeserializer;
    let name = Option::<String>::deserialize(de)?;
    Ok(name.and_then(|name| {
        let name: serde::de::value::StringDeserializer<serde::de::value::Error> =
            name.into_deserializer();
        AgentError::deserialize(name).ok()
    }))
}

/// Answer of an agent to an `AgentRequest`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AgentReply {
    Dir {
        listing: DirListing,
    },
    Repo {
        repo: Option<RepoInfo>,
    },
    /// What `InspectFolder` found: the repository, or else the plain folder.
    Folder {
        repo: Option<RepoInfo>,
        folder: Option<FolderInfo>,
    },
    Log {
        commits: Vec<CommitInfo>,
    },
    Refs {
        refs: RemoteRefs,
    },
    /// A deployment's commands ran: all of them, or up to `failed`.
    Deployed {
        failed: Option<CommandFailure>,
    },
    /// A backup is written: `archive` on the server, `size` bytes.
    BackedUp {
        archive: String,
        size: u64,
        volumes: Vec<String>,
        folder_only: Option<FolderOnly>,
        /// What Docker Compose said, with `FolderOnly::ComposeFailed`.
        detail: Option<String>,
    },
    Restored,
    Deleted,
    /// Bytes of a backup's file read with `ReadBackup`: none past its end.
    BackupChunk {
        #[serde(with = "base64_bytes")]
        data: Vec<u8>,
        /// The file's whole size, in bytes.
        size: u64,
    },
    /// The hub's database is dumped: `archive` on the server, `size` bytes.
    Dumped {
        archive: String,
        size: u64,
    },
    Containers {
        containers: Vec<ContainerInfo>,
        /// The agent follows Docker's events and tells every change
        /// (`AgentMessage::ContainersChanged`); false while it cannot, and
        /// from an older agent, which never does.
        #[serde(default)]
        live: bool,
    },
    /// A container, after an action.
    Container {
        container: ContainerInfo,
    },
    /// The running containers' CPU and memory, by name.
    ContainerStats {
        stats: Vec<ContainerStats>,
    },
    /// Unused images were deleted.
    ImagesPruned {
        pruned: PrunedImages,
    },
    /// The log is followed: its lines come as `AgentMessage::Logs`.
    Following,
    /// How the reverse proxy is once a `Proxy` request was applied; `seq` as
    /// in `AgentMessage::ProxyStatus`.
    Proxy {
        seq: u64,
        status: ProxyStatus,
    },
    Security {
        report: SecurityReport,
    },
    ProxyTop {
        top: TrafficTop,
    },
    /// How the firewall holds the bans once a `Bans` request was applied.
    Bans {
        firewall: FirewallStatus,
    },
    /// A vulnerability scan runs.
    ScanStarted,
    /// A workspace, after `CreateWorkspace`, `StartWorkspace` or `StopWorkspace`.
    Workspace {
        workspace: WorkspaceInfo,
    },
    Workspaces {
        workspaces: Vec<WorkspaceInfo>,
    },
    WorkspaceStatus {
        status: WorkspaceStatus,
    },
    WorkspaceDiff {
        diff: WorkspaceDiff,
    },
    /// The databases of a project; `truncated` as in `ProjectDatabases`.
    Databases {
        sources: Vec<DatabaseSource>,
        truncated: bool,
    },
    Database {
        answer: DatabaseAnswer,
    },
    Error {
        code: AgentError,
        message: String,
    },
}

/// The command of a deployment that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandFailure {
    /// Its position in the list, from 0.
    pub command: u32,
    /// Its exit code; none when it was stopped (timeout, signal).
    pub exit_code: Option<i32>,
}

/// Why an agent could not carry out a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentError {
    NotFound,
    NotADirectory,
    PermissionDenied,
    AlreadyExists,
    InvalidPath,
    InvalidUrl,
    NotARepository,
    /// The working tree has uncommitted changes.
    Dirty,
    /// No such branch or tag on the remote.
    UnknownRef,
    /// git ran and failed; the message holds what it printed.
    Git,
    /// The server has no Docker the agent can reach (no socket, or refused).
    NoDocker,
    /// Docker refused or failed; the message holds what it said.
    Docker,
    /// Too many container logs are followed at once on the server.
    Busy,
    /// The container runs: it has to be stopped first.
    ContainerRunning,
    /// Another user than the repository's owner can change it or a folder
    /// above it, so the agent runs no git there. Older hubs get
    /// `NotARepository`.
    UnsafeRepository,
    /// No vulnerability scanner runs on the server. Older hubs get `NotFound`.
    NoScanner,
    /// No such AI workspace on the server. Older hubs get `NotFound`.
    NoWorkspace,
    /// The workspace's container is stopped: start it first. Older hubs get
    /// `Docker`.
    WorkspaceStopped,
    /// The workspace's clone has no change to commit. Older hubs get `Git`.
    NothingToCommit,
    /// The remote refused the push: it has commits the branch lacks. Older
    /// hubs get `Git`.
    PushRejected,
    /// `HINOKO_AGENT_DATABASES` turns databases off on the server. Older hubs
    /// get `PermissionDenied`.
    DatabasesOff,
    /// An earlier deployment, version switch or restore still runs in the
    /// folder. Older hubs get `Other`.
    DeployRunning,
    Other,
}

impl AgentError {
    /// The code sent in its place to hubs that don't know it, see
    /// `AgentMessage::Reply::error`.
    pub fn fallback(self) -> Self {
        match self {
            Self::UnsafeRepository => Self::NotARepository,
            Self::NoScanner | Self::NoWorkspace => Self::NotFound,
            Self::WorkspaceStopped => Self::Docker,
            Self::NothingToCommit | Self::PushRejected => Self::Git,
            Self::DatabasesOff => Self::PermissionDenied,
            Self::DeployRunning => Self::Other,
            code => code,
        }
    }
}

impl AgentReply {
    /// The reply of an `AgentMessage::Reply`, with the exact code of its
    /// error when the agent sent one apart.
    pub fn with_error(mut self, error: Option<AgentError>) -> Self {
        if let (Self::Error { code, .. }, Some(error)) = (&mut self, error) {
            *code = error;
        }
        self
    }
}

/// What an agent found at a project's path during its last scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectReport {
    pub id: Uuid,
    /// `None` when there is no git repository at the path anymore.
    pub repo: Option<RepoInfo>,
    /// The folder at the path when it holds no git repository; `None` with
    /// `repo` when nothing is there. Agents without `AgentHello::folders`
    /// never send it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<FolderInfo>,
}

/// A project folder without git.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct FolderInfo {
    /// Main framework or language, guessed from the files, as in a repository.
    pub stack: Option<String>,
}

/// The state of a git repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct RepoInfo {
    /// Checked-out branch; `None` on a detached HEAD.
    pub branch: Option<String>,
    /// Last commit; `None` in a repository without commits.
    pub head: Option<CommitInfo>,
    /// URL of the `origin` remote, without credentials.
    pub remote_url: Option<String>,
    /// The working tree has uncommitted changes.
    pub dirty: bool,
    /// Main framework or language, guessed from the files, e.g. "Next.js".
    pub stack: Option<String>,
    /// Commits the branch is behind its remote counterpart, as of the last fetch.
    #[serde(default)]
    pub behind: Option<u32>,
    /// The release checked out: the newest tag on the current commit.
    #[serde(default)]
    pub tag: Option<String>,
    /// When following releases: the newest tag matching the pattern, when it is
    /// newer than `tag` (none when up to date).
    #[serde(default)]
    pub latest: Option<String>,
    /// Last successful fetch from `origin`.
    #[serde(default)]
    pub fetched_at: Option<Timestamp>,
    /// Why the last fetch failed; cleared by the next success.
    #[serde(default)]
    pub fetch_error: Option<FetchError>,
}

/// A failed fetch: what went wrong, and git's own words.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct FetchError {
    pub reason: FetchFailure,
    /// git's last lines of error output.
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum FetchFailure {
    /// The repository is on a read-only file system.
    ReadOnly,
    /// The remote refused the server's credentials (SSH key, token).
    Auth,
    /// The remote could not be reached (DNS, network, refused connection).
    Unreachable,
    /// The remote did not answer in time.
    Timeout,
    /// Anything else, such as a file of the repository that belongs to
    /// another user: `detail` names it.
    Other,
}

/// One commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct CommitInfo {
    pub sha: String,
    /// First line of the message.
    pub summary: String,
    pub author: String,
    /// Commit date.
    pub at: Timestamp,
}

/// The folders inside a folder of a server, for the file browser.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DirListing {
    /// Absolute, normalized path of the folder.
    pub path: String,
    /// `None` at the root.
    pub parent: Option<String>,
    /// The folder is a git repository.
    pub repo: bool,
    /// Sub-folders, sorted by name.
    pub entries: Vec<DirEntry>,
    /// More folders exist than the agent listed.
    pub truncated: bool,
    /// Another user can change the folder or one above it, so the agent
    /// clones nothing into it. Older agents never say so.
    #[serde(default)]
    pub shared: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DirEntry {
    pub name: String,
    /// The folder is a git repository.
    pub repo: bool,
}

/// A Docker container of a server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ContainerInfo {
    pub id: String,
    /// Without Docker's leading slash.
    pub name: String,
    pub image: String,
    pub state: ContainerState,
    /// Its health check's verdict, when it has one.
    pub health: Option<ContainerHealth>,
    /// How its last run ended, once stopped.
    pub exit_code: Option<i32>,
    /// Published and exposed ports, by container port.
    pub ports: Vec<ContainerPort>,
    /// The Compose project and service it belongs to.
    pub compose_project: Option<String>,
    pub compose_service: Option<String>,
    /// The folder Compose ran from (`com.docker.compose.project.working_dir`),
    /// a path on the server.
    pub working_dir: Option<String>,
    /// Restarts done by its restart policy.
    pub restart_count: u32,
    pub created_at: Timestamp,
    pub started_at: Option<Timestamp>,
    pub finished_at: Option<Timestamp>,
}

/// A container restarted by its restart policy (Docker's restart count grew).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoRestart {
    /// Its name.
    pub container: String,
    pub working_dir: Option<String>,
    #[serde(default)]
    pub compose_project: Option<String>,
    /// Restarts since the previous check.
    pub count: u32,
}

/// Docker's state of a container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum ContainerState {
    Created,
    Running,
    Paused,
    Restarting,
    Removing,
    Exited,
    Dead,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum ContainerHealth {
    Starting,
    Healthy,
    Unhealthy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ContainerPort {
    /// The port inside the container.
    pub private: u16,
    /// The server's port it is published on, if any.
    pub public: Option<u16>,
    /// The server address it is published on, e.g. "0.0.0.0".
    pub ip: Option<String>,
    /// "tcp", "udp" or "sctp".
    pub protocol: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum ContainerAction {
    Start,
    Stop,
    Restart,
}

/// Whether `name` can designate a container: a Docker name or id, nothing
/// that could be read as another path of Docker's API.
pub fn is_container_name(name: &str) -> bool {
    let mut chars = name.chars();
    name.len() <= 128
        && chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// Answer of `GET /api/servers/{id}/containers` and
/// `GET /api/projects/{id}/containers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ContainerList {
    /// The agent reaches Docker on the server; without it, no containers.
    pub docker: bool,
    /// By name.
    pub containers: Vec<ContainerInfo>,
    /// Every change comes as `LiveEvent::ContainersChanged`: no need to ask
    /// again until then (see `AgentReply::Containers`).
    pub live: bool,
    /// The Compose project of hinoko's own containers on the server, which
    /// hinoko does not delete.
    pub own_compose: Option<String>,
}

/// What a running container uses, as Docker measures it; an item of
/// `GET /api/servers/{id}/container-stats`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ContainerStats {
    pub id: String,
    pub name: String,
    /// CPU used since the previous measure, in percent of one core (200 is two
    /// cores busy), as `docker stats` counts it; none when Docker gave no
    /// time to compare with.
    pub cpu: Option<f32>,
    /// Memory used, in bytes, without the page cache it could give back (as
    /// `docker stats` counts it).
    #[ts(type = "number")]
    pub memory: u64,
    /// The most memory it may use, in bytes: its limit, else the server's memory.
    #[ts(type = "number")]
    pub memory_limit: u64,
}

/// What pruning a server's unused images freed; the answer of
/// `POST /api/servers/{id}/images/prune`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct PrunedImages {
    /// Disk space given back, in bytes. (Docker's list of what it deleted
    /// mixes tags, images and layers: it gives no count of images.)
    #[ts(type = "number")]
    pub space: u64,
}

/// One line of a container's log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct LogLine {
    /// When Docker received it.
    pub ts: Option<Timestamp>,
    pub source: LogSource,
    pub text: String,
}

/// The output a log line comes from; containers with a terminal (TTY) only
/// have `stdout`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum LogSource {
    Stdout,
    Stderr,
}

/// Why a followed container log ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum LogsEnd {
    /// The container stopped or was removed: Docker closed its log.
    Stopped,
    /// The server went offline.
    ServerOffline,
    /// No such container.
    NotFound,
    /// The server has no Docker the agent can reach.
    NoDocker,
    /// Too many logs are followed at once on the server.
    Busy,
    /// Reading the log failed.
    Failed,
    /// The follower's session ended (signed out, revoked or expired).
    SignedOut,
}

/// Messages of `GET /api/servers/{id}/containers/{container}/logs`, a
/// WebSocket following a container's log.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[serde(tag = "type", rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum ContainerLogEvent {
    /// Docker sends the log: its last lines, then the new ones.
    Started,
    Lines {
        lines: Vec<LogLine>,
        /// Lines left out before these, because the browser fell behind.
        dropped: u32,
    },
    /// No more lines; the socket closes.
    Ended { reason: LogsEnd },
}

/// Where a project stands in hinoko, apart from its repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum ProjectState {
    /// The agent is cloning the repository.
    Cloning,
    /// The clone failed; `ProjectSummary::error` says why.
    Failed,
    Ready,
}

impl ProjectState {
    /// The value stored in the database.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cloning => "cloning",
            Self::Failed => "failed",
            Self::Ready => "ready",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        [Self::Cloning, Self::Failed, Self::Ready]
            .into_iter()
            .find(|s| s.as_str() == value)
    }
}

/// What a project's folder is, as last reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum ProjectKind {
    /// A git repository: it has versions, commits and a remote.
    Git,
    /// A plain folder, without git: no version tracking.
    Folder,
}

/// A project: a folder on one of the servers, usually a git repository.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ProjectSummary {
    pub id: Uuid,
    pub server_id: Uuid,
    pub name: String,
    /// Absolute path of the project folder on the server.
    pub path: String,
    pub state: ProjectState,
    /// Why the clone failed, as git put it.
    pub error: Option<String>,
    /// The repository, or the plain folder, was at its path at the last check.
    pub found: bool,
    /// The repository as last reported; kept while the server is offline.
    pub repo: Option<RepoInfo>,
    /// `Folder` once the agent reported a folder without git; follows each report.
    pub kind: ProjectKind,
    /// The plain folder as last reported, with `ProjectKind::Folder`.
    pub folder: Option<FolderInfo>,
    /// When the agent last reported on the project.
    pub checked_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub track: ProjectTrack,
    /// hinoko's own checkout, added by hinoko: it cannot be removed.
    pub builtin: bool,
    /// What deploying runs, in order, in the project folder on the server.
    pub commands: Vec<String>,
}

/// Body of `PATCH /api/projects/{id}`: a new display name. The folder on the
/// server keeps its name.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct RenameProject {
    pub name: String,
}

/// Body of `PUT /api/projects/{id}/commands`.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DeployCommands {
    pub commands: Vec<String>,
}

/// Body of `POST /api/projects/{id}/deploy`: switch first to `target`, if
/// given, then run the project's commands.
#[derive(Debug, Clone, Default, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct StartDeployment {
    #[serde(default)]
    #[ts(optional)]
    pub target: Option<CheckoutTarget>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum DeploymentStatus {
    Running,
    Succeeded,
    Failed,
}

/// Why a deployment failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum DeploymentError {
    /// Switching to the target failed (local changes, unknown ref, git).
    CheckoutFailed,
    /// A command exited with an error or was stopped.
    CommandFailed,
    /// The server went offline meanwhile.
    ServerOffline,
    /// The commands ran longer than allowed.
    TimedOut,
    /// The hub restarted meanwhile.
    Interrupted,
    /// The agent could not run the commands (folder missing…).
    AgentFailed,
    /// An earlier deployment, version switch or restore still ran on the
    /// server.
    DeployRunning,
}

/// One run of a project's deployment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DeploymentSummary {
    pub id: Uuid,
    pub project_id: Uuid,
    pub status: DeploymentStatus,
    /// The branch or tag switched to first, if any.
    pub target: Option<String>,
    /// Who started it; none once their account is gone.
    pub started_by: Option<String>,
    pub started_at: Timestamp,
    pub finished_at: Option<Timestamp>,
    pub error: Option<DeploymentError>,
    /// With `CommandFailed`: which command (from 0) and its exit code.
    pub failed_command: Option<u32>,
    pub exit_code: Option<i32>,
}

/// The output of a deployment: git's then each command's, each command
/// introduced by a `$ command` line.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DeploymentLog {
    pub log: String,
    /// The output went past `MAX_DEPLOYMENT_LOG`: the rest was not kept.
    pub truncated: bool,
}

/// Where a backup, or a restore, stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum BackupStatus {
    Running,
    Succeeded,
    Failed,
}

/// Who asked for a backup: someone, or the project's schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum BackupTrigger {
    Manual,
    Scheduled,
}

/// Why a backup holds the project folder only, without Docker volumes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum FolderOnly {
    /// Docker cannot be reached on the server.
    NoDocker,
    /// hinoko's own project: its volumes hold the hub's database, which a
    /// restore must not replace under the running hub.
    OwnStack,
    /// Docker Compose could not read the folder's configuration (see `detail`).
    ComposeFailed,
}

/// Why a backup or a restore failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum BackupError {
    /// The server went offline meanwhile.
    ServerOffline,
    TimedOut,
    /// The hub restarted meanwhile.
    Interrupted,
    /// The agent could not do it; `detail` says why.
    AgentFailed,
    /// An earlier deployment, version switch or restore still ran on the
    /// server.
    DeployRunning,
}

/// What a running backup or restore is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum BackupStep {
    /// Archiving, or extracting, the project folder.
    Folder,
    /// Archiving, or extracting, the Docker volumes.
    Volumes,
    /// Stopping the project's containers before replacing its files.
    Stopping,
    /// Putting the extracted files in place.
    Replacing,
    /// Starting the stopped containers again.
    Starting,
}

/// The last restore of a backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct RestoreSummary {
    pub status: BackupStatus,
    /// Who started it; none once their account is gone.
    pub started_by: Option<String>,
    pub started_at: Timestamp,
    pub finished_at: Option<Timestamp>,
    pub error: Option<BackupError>,
    /// The agent's message when it failed.
    pub detail: Option<String>,
}

/// An archive of a project's folder, and of its Docker volumes when Docker is
/// there, kept on the project's server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct BackupSummary {
    pub id: Uuid,
    pub project_id: Uuid,
    pub status: BackupStatus,
    pub trigger: BackupTrigger,
    /// Who started it; none when scheduled or once their account is gone.
    pub started_by: Option<String>,
    pub started_at: Timestamp,
    pub finished_at: Option<Timestamp>,
    /// The `.tar.gz` file on the server, once written.
    pub location: Option<String>,
    /// Its size, in bytes.
    #[ts(type = "number | null")]
    pub size: Option<u64>,
    /// The Docker volumes archived with the folder.
    pub volumes: Vec<String>,
    /// Set when the volumes could not be part of it.
    pub folder_only: Option<FolderOnly>,
    pub error: Option<BackupError>,
    /// The agent's message when it failed, or Compose's with `ComposeFailed`.
    pub detail: Option<String>,
    /// The last time it was restored, if ever.
    pub restore: Option<RestoreSummary>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum BackupFrequency {
    Off,
    Daily,
    Weekly,
}

/// When a project is backed up on its own, and how many of those backups are
/// kept. Times are in UTC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct BackupSchedule {
    pub project_id: Uuid,
    pub frequency: BackupFrequency,
    /// Minutes after midnight, UTC.
    pub minute: u16,
    /// With `Weekly`: the day, 0 for Monday to 6 for Sunday, UTC.
    pub weekday: u8,
    /// Scheduled backups kept, the newest; older ones are deleted. Backups
    /// started by hand stay until deleted.
    pub keep: u32,
    /// The next run, while on. A run missed while the server was offline
    /// happens once, as soon as it is back.
    pub next_run: Option<Timestamp>,
}

/// Body of `PUT /api/projects/{id}/backup-schedule`.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct BackupScheduleUpdate {
    pub frequency: BackupFrequency,
    pub minute: u16,
    pub weekday: u8,
    pub keep: u32,
}

/// Body of `POST /api/backups/{id}/restore`: the project's name, typed again.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct RestoreBackup {
    pub confirm: String,
}

/// A dump of the hub's database (`pg_dump`, custom format), written by the
/// hub's own agent on the hub's machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct HubBackupSummary {
    pub id: Uuid,
    pub status: BackupStatus,
    pub trigger: BackupTrigger,
    /// Who started it; none when scheduled or once their account is gone.
    pub started_by: Option<String>,
    pub started_at: Timestamp,
    pub finished_at: Option<Timestamp>,
    /// The server it is kept on, the hub's own; none once removed from hinoko.
    pub server_id: Option<Uuid>,
    /// The `.dump` file on the server, once written.
    pub location: Option<String>,
    /// Its size, in bytes.
    #[ts(type = "number | null")]
    pub size: Option<u64>,
    pub error: Option<BackupError>,
    /// The agent's message when it failed: what `pg_dump` or Docker said.
    pub detail: Option<String>,
}

/// When the hub's database is backed up on its own, and how many of those
/// backups are kept. Times are in UTC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct HubBackupSchedule {
    pub frequency: BackupFrequency,
    /// Minutes after midnight, UTC.
    pub minute: u16,
    /// With `Weekly`: the day, 0 for Monday to 6 for Sunday, UTC.
    pub weekday: u8,
    /// Scheduled backups kept, the newest. Backups started by hand stay until
    /// deleted.
    pub keep: u32,
    /// The next run, while on. A run missed while the hub's agent was offline
    /// happens once, as soon as it is back.
    pub next_run: Option<Timestamp>,
}

/// Body of `POST /api/backups/{id}/download` and
/// `POST /api/hub-backups/{id}/download`: the account's password, typed again.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct BackupDownload {
    pub password: String,
}

/// Where the browser downloads a backup from: a path of the hub, for the
/// account that asked, valid once and for a minute.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DownloadLink {
    pub url: String,
}

/// Body of `POST /api/projects`: a folder already on the server, a git
/// repository or not.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct NewProject {
    pub server_id: Uuid,
    pub path: String,
    pub name: String,
}

/// Body of `POST /api/projects/clone`: clones `url` into `parent/name`.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct CloneProject {
    pub server_id: Uuid,
    pub url: String,
    /// Existing folder the repository is cloned into.
    pub parent: String,
    /// Name of the project and of the folder created for it.
    pub name: String,
}

/// A server as listed by the hub API.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ServerSummary {
    pub id: Uuid,
    pub name: String,
    pub hostname: String,
    pub os: String,
    pub ip: Option<String>,
    pub cpu_cores: u32,
    #[ts(type = "number")]
    pub memory_total: u64,
    #[ts(type = "number")]
    pub disk_total: u64,
    pub agent_version: String,
    pub online: bool,
    pub last_seen: Timestamp,
    pub latest: Option<MetricSample>,
    /// Whether the server's WireGuard tunnel to the hub is up (recent
    /// handshake). Absent when VPN mode is off or the server has no peer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub tunnel_up: Option<bool>,
    /// Whether the server's agent opens terminals (`AgentHello::terminal`);
    /// true while it is offline, since nothing says otherwise.
    #[serde(default = "enabled")]
    pub terminal: bool,
    /// Whether the server's agent runs AI workspaces
    /// (`AgentHello::workspaces`); false while it is offline.
    #[serde(default)]
    pub workspaces: bool,
}

/// A server whose token is issued but whose agent never connected yet.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct PendingServer {
    pub name: String,
    pub created_at: Timestamp,
}

/// Body of `POST /api/servers` (add) and `PATCH /api/servers/{id}` (rename).
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ServerName {
    pub name: String,
}

/// What a server's agent needs to connect, shown once: at creation or when
/// its token is replaced. The hub keeps neither the token nor the private key.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ServerCredentials {
    pub name: String,
    pub token: String,
    /// The agent endpoint through the tunnel, when the server has a VPN peer;
    /// otherwise the agent uses the hub's public address.
    pub hub_url: Option<String>,
    pub vpn: Option<VpnPeerConfig>,
    /// The hub's version: the agent runs the release image of the same
    /// version (tag `v<version>`), so both speak the same protocol.
    pub hub_version: String,
}

/// A freshly issued WireGuard config for a server.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct VpnPeerConfig {
    /// The server's address inside the tunnel.
    pub address: String,
    /// The `wg-quick` config, private key included.
    pub config: String,
    /// Whether the config still holds a placeholder for the hub's public
    /// endpoint (`HINOKO_VPN_ENDPOINT` is not set).
    pub endpoint_missing: bool,
}

/// One bucket of aggregated metrics, used by charts.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct MetricPoint {
    pub ts: Timestamp,
    pub cpu: f64,
    pub mem_used: f64,
    pub disk_used: f64,
    /// Received + sent bytes per second.
    pub net: f64,
    /// Load average over 1 minute. None without samples of a recent agent,
    /// like the fields below.
    pub load: Option<f64>,
    /// Shares of CPU time, 0–100 (see `MetricSample`).
    pub steal: Option<f64>,
    pub iowait: Option<f64>,
    /// Swap in use, as a percentage of the swap; none without swap.
    pub swap: Option<f64>,
}

/// Time window of a metrics query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum MetricRange {
    #[serde(rename = "1h")]
    Hour,
    #[serde(rename = "6h")]
    SixHours,
    #[serde(rename = "24h")]
    Day,
    #[serde(rename = "7d")]
    Week,
}

impl MetricRange {
    pub fn seconds(self) -> i64 {
        match self {
            Self::Hour => 3_600,
            Self::SixHours => 6 * 3_600,
            Self::Day => 24 * 3_600,
            Self::Week => 7 * 24 * 3_600,
        }
    }
}

/// Events the hub pushes to web clients over `/api/live`.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[serde(tag = "type", rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
// Events are built, serialized and dropped: their size does not matter.
#[allow(clippy::large_enum_variant)]
pub enum LiveEvent {
    Metrics {
        server_id: Uuid,
        sample: MetricSample,
    },
    ServerOnline {
        server: ServerSummary,
    },
    ServerOffline {
        server_id: Uuid,
    },
    ServerRemoved {
        server_id: Uuid,
    },
    /// The server list changed in a way no other event tells: a server
    /// renamed, a pending one added or cancelled, a tunnel up or down. The
    /// list is to be asked again.
    ServersChanged,
    ProjectUpdated {
        project: ProjectSummary,
    },
    ProjectRemoved {
        project_id: Uuid,
    },
    DeploymentUpdated {
        deployment: DeploymentSummary,
    },
    /// More output of a running deployment; `truncated` once it went past
    /// `MAX_DEPLOYMENT_LOG`, after which none comes.
    DeploymentLog {
        deployment_id: Uuid,
        project_id: Uuid,
        text: String,
        truncated: bool,
    },
    /// A project's domain was added, changed or checked.
    DomainUpdated {
        domain: DomainSummary,
    },
    DomainRemoved {
        domain_id: Uuid,
        project_id: Uuid,
    },
    /// A new entry of the activity journal.
    Activity {
        entry: ActivityEntry,
    },
    /// A backup started, ended, or was restored.
    BackupUpdated {
        backup: BackupSummary,
    },
    BackupRemoved {
        backup_id: Uuid,
        project_id: Uuid,
    },
    /// Where a running backup or restore stands: `done` of `total` bytes.
    BackupProgress {
        backup_id: Uuid,
        project_id: Uuid,
        step: BackupStep,
        #[ts(type = "number")]
        done: u64,
        #[ts(type = "number")]
        total: u64,
    },
    BackupScheduleUpdated {
        schedule: BackupSchedule,
    },
    /// A backup of the hub's database started or ended.
    HubBackupUpdated {
        backup: HubBackupSummary,
    },
    HubBackupRemoved {
        backup_id: Uuid,
    },
    HubBackupScheduleUpdated {
        schedule: HubBackupSchedule,
    },
    /// A server's reverse proxy was enabled or disabled, its agent said how it
    /// is, or its routes changed.
    ProxyUpdated {
        proxy: ProxyOverview,
    },
    /// A server's containers changed: its lists, and its projects', are
    /// out of date.
    ContainersChanged {
        server_id: Uuid,
    },
    /// An alert opened, changed or resolved (`resolved_at` set).
    AlertUpdated {
        alert: Alert,
    },
    /// A server's agent reported its security checklist.
    SecurityUpdated {
        security: ServerSecurity,
    },
    /// A server's scanner started, stopped or ended a scan, or the hub
    /// downloaded its feeds again: `GET /api/vulnerabilities` is to be asked
    /// again.
    VulnerabilitiesChanged,
}

/// What a web client asks over `/api/live`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "type", rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum LiveCommand {
    /// The servers whose metrics the client shows, replacing the previous
    /// list: `LiveEvent::Metrics` comes only for them. A new connection
    /// watches none. Every other event comes for every server.
    WatchMetrics { server_ids: Vec<Uuid> },
}

/// What happened, in the activity journal. Features add their own kinds here
/// (and one entry in `web/src/activity/kinds.ts` for how to show them).
///
/// The `details` of an entry hold what the message needs, per kind:
/// - deployments: `target` (branch or tag, when switched), `error` on failure;
/// - `ProjectVersionChanged`: `from` and `to` (a branch or a release);
/// - `ProjectTrackChanged`: `track` (`branch` or the release pattern);
/// - containers: `container` (names, comma-separated, when a whole project is
///   restarted); `ContainerAutoRestarted` adds `count`, the restarts it tells of;
///   `TerminalOpened` has `container` too for a shell in a container;
///   `ImagesPruned`: `size`, the disk space freed, in bytes;
/// - domain kinds: `domain` (the host name); `DomainAdded` adds `port` or
///   `container` (`service:port`) when it leads to one, `DomainPortChanged`
///   `from` and `to` (ports), or `from_container` and `to_container` (each
///   absent for none), `DomainHeadersChanged` `headers`, the names of the
///   response headers set (comma-separated, absent for none; never their
///   values), `DomainLimitsChanged` `addresses`, the allowed addresses
///   (comma-separated, absent for anyone), and `max_request_mb` (absent for
///   no limit), `DomainStickyChanged` `sticky` (`true` or `false`).
/// - backups: `size` in bytes on success, `trigger` (`manual` or `scheduled`),
///   `error` on failure; the hub's own (`HubBackupSucceeded`,
///   `HubBackupFailed`) have the hub's server. `BackupDownloaded`:
///   `backup_at`, when the backup was taken, and `hub` (`true`) for one of
///   the hub's database, else the project.
/// - `ProxyFailed`: `error`, the kind of `ProxyError`, and `message`, what
///   Docker or Caddy said or who holds the ports, when there is one.
/// - apps (OpenID Connect clients): `app`, the app's name; `AppAccessRevoked`
///   and `AppTokenReused` add `username`, the account whose access was
///   revoked.
/// - gate kinds: `paths`, the open paths (comma-separated), when there are;
///   `token`, the name of the access token, for the token kinds.
/// - alert kinds: `alert`, the `AlertKind`, `severity`, `domain` for an alert
///   about a domain, and the alert's own `details`.
/// - ban kinds: `address`; `AddressBanned` adds `until`, when the ban ends
///   (RFC 3339), and for a ban of the automatic rule, which has no account,
///   `automatic` (`true`) and `attempts`, the attempts counted.
///   `BanAllowlistChanged`: `entries`, the new allowlist (comma-separated,
///   absent when empty), and `lifted`, the bans it lifted (comma-separated,
///   absent for none).
/// - vulnerability kinds: `vulnerability`, `package`, and `location`
///   (`host`, `image` or `project`, with the project in the entry) with
///   `image` for an image, or `everywhere` (`true`) for every location;
///   `VulnerabilityDismissed` adds `reason`, a `DismissalReason`, and
///   `note`, when there is one.
/// - `DatabaseQueried`: `container` or `file`, where the database is,
///   `database` for a server's, and `query`, its first `MAX_LOGGED_QUERY`
///   characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum ActivityKind {
    DeploymentStarted,
    DeploymentSucceeded,
    DeploymentFailed,
    ServerAdded,
    ServerRemoved,
    ServerOnline,
    ServerOffline,
    ProjectAdded,
    ProjectRemoved,
    ProjectRenamed,
    ProjectVersionChanged,
    ProjectTrackChanged,
    DomainDown,
    DomainUp,
    DomainCertExpiring,
    DomainAdded,
    DomainRemoved,
    DomainPortChanged,
    DomainHeadersChanged,
    DomainLimitsChanged,
    DomainStickyChanged,
    SessionRevoked,
    SignInsThrottled,
    /// `username` is whose account it is; by the account itself, or by another
    /// one for `TwoFactorReset`.
    TwoFactorEnabled,
    TwoFactorDisabled,
    TwoFactorReset,
    RecoveryCodesRegenerated,
    /// A recovery code was used to sign in (`remaining`: codes left).
    RecoveryCodeUsed,
    /// The workspace now requires, or no longer requires, two-factor
    /// authentication (`required`: `true` or `false`).
    TwoFactorRequirementChanged,
    MemberAdded,
    MemberRemoved,
    /// An account's role or projects changed (`username`, `role`).
    MemberAccessChanged,
    WorkspaceRenamed,
    TerminalOpened,
    /// By a user, like the next two.
    ContainerStarted,
    ContainerStopped,
    ContainerRestarted,
    /// By its restart policy, as Docker counted (`AutoRestart`).
    ContainerAutoRestarted,
    /// A stopped container deleted, by a user like the next one.
    ContainerDeleted,
    /// A server's unused images deleted (`size`: the space freed, in bytes).
    ImagesPruned,
    BackupSucceeded,
    BackupFailed,
    BackupRestored,
    BackupRestoreFailed,
    /// A backup of the hub's database, ended.
    HubBackupSucceeded,
    HubBackupFailed,
    /// A backup's file, a project's or the hub's, downloaded by a user.
    BackupDownloaded,
    ProxyEnabled,
    ProxyDisabled,
    ProxyAccessLogEnabled,
    ProxyAccessLogDisabled,
    /// Once per distinct error, while the proxy should run.
    ProxyFailed,
    AppAdded,
    AppRemoved,
    AppEnabled,
    AppDisabled,
    AppSecretRotated,
    /// An account signed in to an app, once per hub session.
    AppSignedIn,
    /// From the security page.
    AppAccessRevoked,
    /// A refresh token came back after it was used: its grant is revoked.
    AppTokenReused,
    /// A project's domains ask for a hinoko sign-in, or no longer do.
    GateEnabled,
    GateDisabled,
    /// The paths a protected project leaves open changed.
    GateOpenPathsChanged,
    /// An access token of a project was created, or revoked (`token`: its name).
    GateTokenCreated,
    GateTokenRevoked,
    /// An alert opened, or resolved (`Alert`).
    AlertOpened,
    AlertResolved,
    /// The tunnel's zones changed, and with them its root certificate
    /// (`zones`: the new ones, comma-separated; none when there are none).
    TunnelZonesChanged,
    /// An address banned by an account or by the automatic rule, or banned
    /// again with a new end.
    AddressBanned,
    /// A ban lifted by an account before its end.
    AddressUnbanned,
    BanAllowlistChanged,
    /// A vulnerability marked as needing no action, or its mark removed.
    VulnerabilityDismissed,
    VulnerabilityReopened,
    /// A query run from the database browser.
    DatabaseQueried,
    /// AI workspaces (`name`): created (`preset`, `branch`), started,
    /// stopped (`idle`: `true` when stopped for want of a terminal),
    /// removed (`files_deleted`: `true` when its folder went with it), its
    /// changes committed (`commit`, `summary`) and its branch pushed
    /// (`branch`).
    AiWorkspaceCreated,
    AiWorkspaceStarted,
    AiWorkspaceStopped,
    AiWorkspaceRemoved,
    AiWorkspaceCommitted,
    AiWorkspacePushed,
    /// A custom AI agent preset (`preset`).
    AiPresetAdded,
    AiPresetChanged,
    AiPresetDeleted,
    /// An AI credential set, or removed (`removed`: `true`): `scope` is
    /// `workspace` (with `workspace` and `variable`), `account` (with
    /// `variable`) or `project` (the push credential, with `credential`,
    /// a `PushCredentialKind`).
    AiCredentialChanged,
    /// An action an AI analysis proposed, applied by an administrator:
    /// `action` (an `AiAction`), `target` when it has one (a container, a
    /// version, an address), and `alert`, the kind of the alert it was for.
    AiActionApplied,
    /// An MCP token of an account was created, or revoked (`token`: its name;
    /// `owner`: its account; `ended`: `true` when revoked with the account's
    /// sessions, by a password change, a sign-out of the others or rights
    /// taken away).
    McpTokenCreated,
    McpTokenRevoked,
}

impl ActivityKind {
    /// The name stored in the database and sent over the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DeploymentStarted => "deployment_started",
            Self::DeploymentSucceeded => "deployment_succeeded",
            Self::DeploymentFailed => "deployment_failed",
            Self::ServerAdded => "server_added",
            Self::ServerRemoved => "server_removed",
            Self::ServerOnline => "server_online",
            Self::ServerOffline => "server_offline",
            Self::ProjectAdded => "project_added",
            Self::ProjectRemoved => "project_removed",
            Self::ProjectRenamed => "project_renamed",
            Self::ProjectVersionChanged => "project_version_changed",
            Self::ProjectTrackChanged => "project_track_changed",
            Self::DomainDown => "domain_down",
            Self::DomainUp => "domain_up",
            Self::DomainCertExpiring => "domain_cert_expiring",
            Self::DomainAdded => "domain_added",
            Self::DomainRemoved => "domain_removed",
            Self::DomainPortChanged => "domain_port_changed",
            Self::DomainHeadersChanged => "domain_headers_changed",
            Self::DomainLimitsChanged => "domain_limits_changed",
            Self::DomainStickyChanged => "domain_sticky_changed",
            Self::SessionRevoked => "session_revoked",
            Self::SignInsThrottled => "sign_ins_throttled",
            Self::TwoFactorEnabled => "two_factor_enabled",
            Self::TwoFactorDisabled => "two_factor_disabled",
            Self::TwoFactorReset => "two_factor_reset",
            Self::RecoveryCodesRegenerated => "recovery_codes_regenerated",
            Self::RecoveryCodeUsed => "recovery_code_used",
            Self::TwoFactorRequirementChanged => "two_factor_requirement_changed",
            Self::MemberAdded => "member_added",
            Self::MemberRemoved => "member_removed",
            Self::MemberAccessChanged => "member_access_changed",
            Self::WorkspaceRenamed => "workspace_renamed",
            Self::TerminalOpened => "terminal_opened",
            Self::ContainerStarted => "container_started",
            Self::ContainerStopped => "container_stopped",
            Self::ContainerRestarted => "container_restarted",
            Self::ContainerAutoRestarted => "container_auto_restarted",
            Self::ContainerDeleted => "container_deleted",
            Self::ImagesPruned => "images_pruned",
            Self::BackupSucceeded => "backup_succeeded",
            Self::BackupFailed => "backup_failed",
            Self::BackupRestored => "backup_restored",
            Self::BackupRestoreFailed => "backup_restore_failed",
            Self::HubBackupSucceeded => "hub_backup_succeeded",
            Self::HubBackupFailed => "hub_backup_failed",
            Self::BackupDownloaded => "backup_downloaded",
            Self::ProxyEnabled => "proxy_enabled",
            Self::ProxyDisabled => "proxy_disabled",
            Self::ProxyAccessLogEnabled => "proxy_access_log_enabled",
            Self::ProxyAccessLogDisabled => "proxy_access_log_disabled",
            Self::ProxyFailed => "proxy_failed",
            Self::AppAdded => "app_added",
            Self::AppRemoved => "app_removed",
            Self::AppEnabled => "app_enabled",
            Self::AppDisabled => "app_disabled",
            Self::AppSecretRotated => "app_secret_rotated",
            Self::AppSignedIn => "app_signed_in",
            Self::AppAccessRevoked => "app_access_revoked",
            Self::AppTokenReused => "app_token_reused",
            Self::GateEnabled => "gate_enabled",
            Self::GateDisabled => "gate_disabled",
            Self::GateOpenPathsChanged => "gate_open_paths_changed",
            Self::GateTokenCreated => "gate_token_created",
            Self::GateTokenRevoked => "gate_token_revoked",
            Self::AlertOpened => "alert_opened",
            Self::AlertResolved => "alert_resolved",
            Self::TunnelZonesChanged => "tunnel_zones_changed",
            Self::AddressBanned => "address_banned",
            Self::AddressUnbanned => "address_unbanned",
            Self::BanAllowlistChanged => "ban_allowlist_changed",
            Self::VulnerabilityDismissed => "vulnerability_dismissed",
            Self::VulnerabilityReopened => "vulnerability_reopened",
            Self::DatabaseQueried => "database_queried",
            Self::AiWorkspaceCreated => "ai_workspace_created",
            Self::AiWorkspaceStarted => "ai_workspace_started",
            Self::AiWorkspaceStopped => "ai_workspace_stopped",
            Self::AiWorkspaceRemoved => "ai_workspace_removed",
            Self::AiWorkspaceCommitted => "ai_workspace_committed",
            Self::AiWorkspacePushed => "ai_workspace_pushed",
            Self::AiPresetAdded => "ai_preset_added",
            Self::AiPresetChanged => "ai_preset_changed",
            Self::AiPresetDeleted => "ai_preset_deleted",
            Self::AiCredentialChanged => "ai_credential_changed",
            Self::AiActionApplied => "ai_action_applied",
            Self::McpTokenCreated => "mcp_token_created",
            Self::McpTokenRevoked => "mcp_token_revoked",
        }
    }
}

/// One line of the activity journal. Names are kept as they were when it
/// happened, so entries outlive the server or project they are about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ActivityEntry {
    /// Position in the journal: grows with time, the cursor of pagination.
    #[ts(type = "number")]
    pub id: i64,
    pub at: Timestamp,
    pub kind: ActivityKind,
    pub server_id: Option<Uuid>,
    pub server: Option<String>,
    pub project_id: Option<Uuid>,
    pub project: Option<String>,
    /// Who did it; none when hinoko did, or once their account is gone.
    pub user: Option<String>,
    pub details: std::collections::BTreeMap<String, String>,
}

/// A page of the journal, newest first.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ActivityPage {
    pub entries: Vec<ActivityEntry>,
    /// Pass it as `before` to get the next page; none at the end.
    #[ts(type = "number | null")]
    pub next_before: Option<i64>,
}

/// Entries newer than what the account last marked as seen.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ActivityUnread {
    #[ts(type = "number")]
    pub count: i64,
}

/// Text messages the web client sends on a terminal's WebSocket
/// (`/api/servers/{id}/terminal`); keystrokes go as binary messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "type", rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum TerminalCommand {
    /// The terminal now shows `cols` × `rows` characters.
    Resize { cols: u16, rows: u16 },
    /// One more output message was written to the screen: the shell may send
    /// another (see [`TERMINAL_WINDOW`]).
    Ack,
}

/// Text messages the hub sends on a terminal's WebSocket; the shell's output
/// comes as binary messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "type", rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum TerminalEvent {
    /// The terminal is over; the hub closes the WebSocket next.
    Ended {
        reason: TerminalEnd,
        /// With `Exited`: the shell's exit code, none when it was killed.
        exit_code: Option<i32>,
        /// With `Failed`: what went wrong, in the agent's words.
        detail: Option<String>,
    },
}

/// Why a terminal ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum TerminalEnd {
    /// The shell exited.
    Exited,
    /// The server is offline, or went offline meanwhile.
    ServerOffline,
    /// The server already has as many terminals open as the hub allows.
    TooMany,
    /// The shell could not start, or the agent did not answer.
    Failed,
    /// The session was signed out or revoked.
    SignedOut,
    /// A shell in a container was asked of an agent too old to open one.
    AgentOutdated,
    /// The server's agent refuses terminals (`AgentHello::terminal`).
    Disabled,
}

/// The signed-in user, as shown by the web UI.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct UserInfo {
    pub username: String,
    pub role: AccountRole,
    pub preferences: Preferences,
}

/// What an account may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "lowercase")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum AccountRole {
    /// Every right: servers, projects, terminals, settings and accounts.
    Admin,
    /// Only signs in to the projects an administrator chose: their protected
    /// domains and the apps that sign in with hinoko. Of the hub, reaches
    /// only its own profile.
    Member,
}

impl AccountRole {
    /// The value stored in the database and sent over the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Member => "member",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "admin" => Some(Self::Admin),
            "member" => Some(Self::Member),
            _ => None,
        }
    }
}

/// Display preferences saved on the account. `None` follows the browser
/// (language, time zone) or the language (date and time formats).
///
/// Timestamps always travel and are stored in UTC; these only change how the
/// web UI displays them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct Preferences {
    /// UI language, one of the web UI's locales.
    pub locale: Option<String>,
    /// IANA time zone, e.g. `Europe/Paris`.
    pub time_zone: Option<String>,
    pub date_format: Option<DateFormat>,
    pub time_format: Option<TimeFormat>,
}

/// Order of a numeric date.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "lowercase")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum DateFormat {
    /// 31/01/2026
    Dmy,
    /// 01/31/2026
    Mdy,
    /// 2026-01-31
    Ymd,
}

/// 12- or 24-hour clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "lowercase")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum TimeFormat {
    H12,
    H24,
}

impl DateFormat {
    pub const ALL: [Self; 3] = [Self::Dmy, Self::Mdy, Self::Ymd];

    /// The value stored in the database and sent over the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dmy => "dmy",
            Self::Mdy => "mdy",
            Self::Ymd => "ymd",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.as_str() == value)
    }
}

impl TimeFormat {
    pub const ALL: [Self; 2] = [Self::H12, Self::H24];

    /// The value stored in the database and sent over the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::H12 => "h12",
            Self::H24 => "h24",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.as_str() == value)
    }
}

/// Answer of `GET /api/auth/status`.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AuthStatus {
    /// No account exists yet: the first-run setup form must be shown.
    pub setup_required: bool,
    /// The user behind the session cookie, if any.
    pub user: Option<UserInfo>,
    /// The hub offers terminals (`HINOKO_TERMINAL`, on by default). Told to a
    /// signed-in user only: false for anybody else.
    #[serde(default = "enabled")]
    pub terminal: bool,
}

/// Body of `POST /api/auth/login`.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct Credentials {
    pub username: String,
    pub password: String,
}

/// Body of `POST /api/auth/setup`, which creates the first account.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct SetupInput {
    pub username: String,
    pub password: String,
    /// The one-time setup token the hub writes to its log when it starts
    /// without any account. Missing is refused like a wrong one.
    #[serde(default)]
    pub token: String,
}

/// Answer of `GET /api/me` and `PATCH /api/me`: the signed-in user's account.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct Profile {
    pub username: String,
    /// Sent to apps that sign in with hinoko, with the `email` scope.
    pub email: Option<String>,
    pub preferences: Preferences,
    pub created_at: Timestamp,
    /// This is the hub's only administrator: deleting it is refused, since
    /// nobody could manage the hub any more (or, as the only account, the hub
    /// would go back to first-run setup and be claimable by anyone).
    pub last_admin: bool,
}

/// Body of `PATCH /api/me`: only the fields present change.
#[derive(Debug, Clone, Default, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ProfileUpdate {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub username: Option<String>,
    /// The account's password: needed to change the username, so that a
    /// stolen session cannot take the account's name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub password: Option<String>,
    /// `null` removes the address.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    #[ts(optional)]
    pub email: Option<Option<String>>,
    /// `null` goes back to the browser's language.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    #[ts(optional)]
    pub locale: Option<Option<String>>,
    /// `null` goes back to the browser's time zone.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    #[ts(optional)]
    pub time_zone: Option<Option<String>>,
    /// `null` goes back to the language's format.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    #[ts(optional)]
    pub date_format: Option<Option<DateFormat>>,
    /// `null` goes back to the language's format.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    #[ts(optional)]
    pub time_format: Option<Option<TimeFormat>>,
}

/// Tells a field sent as `null` (`Some(None)`) from a missing one (`None`).
fn present<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// Body of `POST /api/me/password`.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct PasswordChange {
    pub current_password: String,
    pub new_password: String,
}

/// Body of `DELETE /api/me`: the password, and the username typed again.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AccountDeletion {
    pub password: String,
    pub username: String,
}

/// One of the signed-in user's sessions, in `GET /api/me/sessions`.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct SessionInfo {
    pub id: Uuid,
    pub created_at: Timestamp,
    pub last_seen_at: Timestamp,
    pub expires_at: Timestamp,
    /// Browser and OS, e.g. "Firefox · Windows"; `None` when unknown.
    pub device: Option<String>,
    /// The session making this request.
    pub current: bool,
}

/// Answer of `GET /api/vpn`.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct VpnStatus {
    /// The hub runs its embedded WireGuard interface.
    pub enabled: bool,
    /// The hub refuses requests that do not come through the tunnel.
    pub vpn_only: bool,
    /// The hub's address inside the tunnel, when enabled.
    pub hub_address: Option<String>,
}

/// The tunnel's zones: `GET` and `PUT /api/vpn/zones`, in VPN mode. The
/// tunnel's root certificate vouches only for names under them, and inside the
/// tunnel the hub serves no protected domain outside them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct TunnelZones {
    /// Domains such as `example.com`, sorted.
    pub zones: Vec<String>,
    /// When the hub replaces the root that vouches for them: devices then
    /// install the new one. None without zones, when there is no root.
    pub root_replaced_at: Option<Timestamp>,
}

/// Body of `PUT /api/vpn/zones`: every zone, in place of the current ones.
/// Other zones make a new root certificate.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct TunnelZonesUpdate {
    pub zones: Vec<String>,
}

/// A server's network, as its agent sees the host.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct NetworkFacts {
    pub interfaces: Vec<NetInterface>,
    /// Listening TCP sockets and bound UDP sockets, by protocol then port.
    pub listening: Vec<ListeningPort>,
}

/// A network interface of the host and its addresses (loopback and link-local left out).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct NetInterface {
    pub name: String,
    pub addresses: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum TransportProtocol {
    Tcp,
    Udp,
}

/// A socket the host listens on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ListeningPort {
    pub protocol: TransportProtocol,
    /// The address it is bound to (`0.0.0.0`, `::`, `127.0.0.1`...).
    pub address: String,
    pub port: u16,
    /// The program holding the socket, when it could be found.
    pub process: Option<String>,
    pub pid: Option<u32>,
}

/// What the hub knows about a server's network.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ServerNetwork {
    pub server_id: Uuid,
    /// When the agent reported it.
    pub updated_at: Timestamp,
    pub facts: NetworkFacts,
}

/// Body of `POST /api/projects/{id}/domains`: added all together, or none.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct NewDomains {
    /// One or more names, separated by commas, spaces or new lines.
    /// `*.example.com` covers every name one label below `example.com`.
    #[serde(alias = "hostname")]
    pub hostnames: String,
    /// The port of the project's server they all lead to.
    #[serde(default)]
    pub port: Option<u16>,
    /// Or the container of the project they all lead to.
    #[serde(default)]
    pub container: Option<DomainContainer>,
    /// Or where they all redirect.
    #[serde(default)]
    pub redirect: Option<DomainRedirect>,
}

/// Body of `PUT /api/domains/{id}/port`: the port of the server or the
/// container the domain leads to, or where it redirects; none to clear it.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DomainPort {
    pub port: Option<u16>,
    #[serde(default)]
    pub container: Option<DomainContainer>,
    #[serde(default)]
    pub redirect: Option<DomainRedirect>,
}

/// Where a domain sends its visitors instead of an app: another domain or an
/// HTTPS URL.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DomainRedirect {
    /// An HTTPS URL as the hub writes it (`https://example.com/`). In a body,
    /// a domain name alone stands for its root (`example.com`).
    pub to: String,
    /// `308 Permanent Redirect`, else `307 Temporary Redirect`.
    pub permanent: bool,
    /// The path and query asked for follow the path of `to`
    /// (`/a?b=1` goes to `https://example.com/a?b=1`); else every request
    /// goes to `to` itself.
    pub keep_path: bool,
}

/// Longest redirect destination, as the hub writes it.
pub const MAX_REDIRECT_LEN: usize = 2048;

/// A container of a domain's project and the port it listens on inside it:
/// where the domain leads instead of a port of the server, with no port
/// published on the server.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DomainContainer {
    /// Its Compose service (`com.docker.compose.service`): the container may
    /// be recreated, the service stays.
    pub service: String,
    /// The port inside the container.
    pub port: u16,
}

/// A response header a domain sets on its app's answers, replacing the app's
/// own value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ResponseHeader {
    pub name: String,
    pub value: String,
}

/// Body of `PUT /api/domains/{id}/headers`: the whole ordered list, which
/// replaces the current one; empty to clear it.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DomainHeaders {
    pub headers: Vec<ResponseHeader>,
}

/// Body of `PUT /api/domains/{id}/sticky`: whether a visitor stays on the
/// same container when the domain's service runs several.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DomainSticky {
    pub sticky: bool,
}

/// Most response headers per domain.
pub const MAX_RESPONSE_HEADERS: usize = 20;

/// Body of `PUT /api/domains/{id}/limits`, and what a domain has: who may
/// reach it and how large a request may be. Both replace the current ones.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DomainLimits {
    /// The client addresses served, IPs and CIDR ranges (IPv4 or IPv6); any
    /// other client gets no answer, its connection closed. Empty: anyone.
    pub allowed: Vec<String>,
    /// Largest request body, in MiB (1 to `MAX_REQUEST_MB`): a larger one
    /// gets `413`. None: no limit.
    pub max_request_mb: Option<u32>,
}

impl DomainLimits {
    /// Neither limit is set.
    pub fn is_empty(&self) -> bool {
        self.allowed.is_empty() && self.max_request_mb.is_none()
    }
}

/// Answer to `POST /api/domains/{id}/limits/lockout`: whether the allowed
/// addresses typed would close the domain to the one who asks.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct LimitsLockout {
    /// The address the domain's proxy checks for this request, when no entry
    /// covers it. None when they cover it, when the list is empty, and when the
    /// hub cannot tell which address the proxy checks.
    pub refused: Option<String>,
}

/// Most allowed addresses per domain.
pub const MAX_ALLOWED_ADDRESSES: usize = 50;
/// Largest request size limit, in MiB.
pub const MAX_REQUEST_MB: u32 = 10_240;

/// Answer (422) to a `POST /api/projects/{id}/domains` of which a name was
/// refused: nothing was added.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DomainsRefused {
    /// Always `domains_refused`.
    pub error: String,
    /// Each refused name, in the order of the list.
    pub refused: Vec<DomainRefusal>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DomainRefusal {
    /// The name as it was read from the list (lowercase).
    pub hostname: String,
    pub reason: DomainRefusalReason,
    /// The project that already has the name (`taken`).
    pub project_id: Option<Uuid>,
}

/// Why a name of a list of domains was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum DomainRefusalReason {
    /// Not a public domain name.
    Invalid,
    /// A `*` other than the whole leftmost label (`a.*.example.com`, `*example.com`).
    WildcardMisplaced,
    /// A wildcard right above a public suffix (`*.com`, `*.co.uk`).
    WildcardTooBroad,
    /// A project already has this name.
    Taken,
    /// Over the most domains a project can have.
    TooMany,
}

/// A domain of a project and the result of its last check.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DomainSummary {
    pub id: Uuid,
    pub project_id: Uuid,
    /// A name, or a wildcard (`*.example.com`) covering every name one label below.
    pub hostname: String,
    /// The domain shown under the project's name.
    pub primary: bool,
    /// The port of the project's server it leads to: the entry point it is for.
    pub port: Option<u16>,
    /// Or the container of the project it leads to.
    #[serde(default)]
    pub container: Option<DomainContainer>,
    /// Or where it redirects.
    #[serde(default)]
    pub redirect: Option<DomainRedirect>,
    pub created_at: Timestamp,
    pub status: DomainStatus,
    /// What is wrong, when `status` is not ok.
    pub problems: Vec<DomainProblem>,
    pub check: Option<DomainCheck>,
    /// The domains of any project that cover the same names: a wildcard and
    /// a name right below it. Warnings, they leave `status` as it is.
    pub overlaps: Vec<DomainOverlap>,
    /// Whether the reverse proxy of the project's server serves it, or why
    /// not; none while that server's proxy is disabled.
    pub proxy: Option<ProxyPublication>,
    /// Its project asks for a hinoko sign-in (`ProjectGate`).
    pub protected: bool,
    /// The response headers it sets, in order (`ResponseHeader`).
    #[serde(default)]
    pub headers: Vec<ResponseHeader>,
    /// Who may reach it and how large a request may be.
    #[serde(default)]
    pub limits: DomainLimits,
    /// A visitor stays on the same container of its service while it runs
    /// (`ProxyRoute::sticky`).
    #[serde(default)]
    pub sticky: bool,
}

/// Another domain covering names of this one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DomainOverlap {
    pub kind: OverlapKind,
    /// The other domain.
    pub domain_id: Uuid,
    pub hostname: String,
    pub project_id: Uuid,
    pub port: Option<u16>,
    #[serde(default)]
    pub container: Option<DomainContainer>,
    #[serde(default)]
    pub redirect: Option<DomainRedirect>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum OverlapKind {
    /// A wildcard and a name it covers lead to two projects or ports: for
    /// that name, the exact one wins. On both domains.
    Overlap,
    /// On a name only: the wildcard covering it leads to the same project and
    /// port, so the name adds nothing.
    Redundant,
    /// Another project's domain leads to the same port of the same server,
    /// while a port is the entry point of one project. Names one domain per
    /// other project.
    PortShared,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum DomainStatus {
    /// Not checked yet.
    Pending,
    Ok,
    /// Reachable, but needs a look: certificate expiring soon, DNS not pointing to the server.
    Attention,
    Down,
}

/// Why a domain is not simply ok.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum DomainProblem {
    /// Down: the name has no address.
    DnsNotFound,
    DnsTimeout,
    DnsFailed,
    ConnectFailed,
    ConnectTimeout,
    /// Down: the TLS handshake failed.
    TlsFailed,
    /// Down: the certificate is expired, for another name or not trusted.
    CertInvalid,
    RequestTimeout,
    RequestFailed,
    /// Down: the site answered with a 5xx status.
    ServerError,
    /// Attention: the name points somewhere else than the project's server.
    NotPointingToServer,
    /// Attention: the certificate expires within 14 days.
    CertExpiring,
    /// Attention: nothing listens on the domain's port on the server.
    PortNotListening,
    /// Attention: a container of another project publishes the domain's port.
    PortOtherProject,
    /// Down, behind a CDN: the project's server itself cannot be reached
    /// over HTTPS (TLS handshake or request failed, or no connection while
    /// the check through the CDN fails too).
    OriginUnreachable,
    /// Down, behind a CDN: the server's own certificate is not valid.
    OriginCertInvalid,
    /// Down, behind a CDN: the server itself answered with a 5xx status.
    OriginServerError,
    /// Attention, behind a CDN: the server's own certificate expires within 14 days.
    OriginCertExpiring,
    /// Attention, behind a CDN: the hub could not connect to the project's
    /// server itself (connection refused or timed out) while the name is
    /// served through the CDN: often a firewall that only lets the CDN in.
    OriginBlocked,
    /// Never a problem, only why an HTTPS check has no status: the domain
    /// has allowed addresses, and its proxy closed the hub's request without
    /// an answer, as it does for any client not among them. The certificate
    /// is still checked; the app's answer is not.
    HubNotAllowed,
}

/// What one check of a domain found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DomainCheck {
    pub checked_at: Timestamp,
    /// The name looked up in place of a wildcard: a random one right below it.
    #[serde(default)]
    pub probe: Option<String>,
    /// The A and AAAA records.
    pub addresses: Vec<String>,
    /// Whether one of them is an address of the project's server; unknown when the server's addresses are.
    pub points_to_server: Option<bool>,
    /// Why the name could not be resolved.
    pub dns_error: Option<DomainProblem>,
    /// The HTTPS request; absent when the name has no address.
    pub https: Option<HttpsCheck>,
    pub certificate: Option<CertificateInfo>,
    /// The domain's port on the server, when it has one.
    #[serde(default)]
    pub port: Option<PortCheck>,
    /// The CDN the name is served through: its addresses are the CDN's, or
    /// the CDN's and the server's. `https` and `certificate` then describe
    /// the CDN's edge.
    #[serde(default)]
    pub cdn: Option<Cdn>,
    /// Behind a CDN: what the project's server answered itself; none when
    /// the hub knows no public address of it.
    #[serde(default)]
    pub origin: Option<OriginCheck>,
}

/// A content delivery network a domain can be served through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum Cdn {
    Cloudflare,
}

/// The HTTPS request and certificate of a domain behind a CDN, at the
/// project's server itself: its own public address, with the domain as the
/// TLS name and `Host`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct OriginCheck {
    /// The server's public addresses tried, in order.
    pub addresses: Vec<String>,
    pub https: HttpsCheck,
    pub certificate: Option<CertificateInfo>,
}

/// What the server does with a domain's port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct PortCheck {
    pub port: u16,
    /// Something listens on it (TCP); unknown until the server reported its network.
    pub listening: Option<bool>,
    /// The running container that publishes it, when Docker says one does.
    pub container: Option<String>,
    /// The project that container belongs to, when it is one of hinoko's.
    #[serde(default)]
    pub container_project: Option<Uuid>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct HttpsCheck {
    /// The HTTP status of `GET /`, not followed through redirects.
    pub status: Option<u16>,
    /// Why there is no status.
    pub error: Option<DomainProblem>,
    /// From connecting to the first byte of the answer.
    pub latency_ms: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct CertificateInfo {
    /// Who issued it (organization, else common name).
    pub issuer: String,
    pub not_before: Timestamp,
    pub not_after: Timestamp,
    /// Trusted, matching the name and not expired.
    pub valid: bool,
    /// What the verification said when it is not valid.
    pub error: Option<String>,
}

/// Whether a server's reverse proxy serves a domain, or why not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum ProxyPublication {
    /// A route leads it to its port on the server, or to its container, or
    /// answers its redirect.
    Published,
    /// It leads to no port and no container, and redirects nowhere.
    NoPort,
    /// Its port is 80 or 443, the proxy's own.
    ProxyPort,
    /// A domain of another project leads to the same port of the server
    /// (`OverlapKind::PortShared`).
    PortShared,
    /// A container of another project publishes its port
    /// (`DomainProblem::PortOtherProject`).
    PortOtherProject,
    /// It leads to a container, which the connected agent is too old to
    /// route to: left out until the agent is updated.
    AgentOutdated,
    /// It has limits (`DomainLimits`), which the connected agent is too old
    /// to apply: closed to everyone until the agent is updated, rather than
    /// served to anyone.
    LimitsUnsupported,
    /// It redirects, which the connected agent is too old to do: left out
    /// until the agent is updated.
    RedirectUnsupported,
}

/// A route of a server's reverse proxy: requests for `hostname` go to the
/// server's own `port`, on `127.0.0.1`; or, with `container`, to that port
/// of the container, at its address; or, with `redirect`, the proxy answers
/// them with a redirect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ProxyRoute {
    /// A name, or a wildcard (`*.example.com`) covering one label below.
    pub hostname: String,
    pub port: u16,
    /// Requests need a hinoko sign-in before reaching the port; none: open
    /// to anyone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub gate: Option<RouteGate>,
    /// The container the agent looks up and sends the requests to; none: a
    /// port of the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub container: Option<RouteContainer>,
    /// Headers set on the app's responses, replacing its own; an agent without
    /// `AgentHello::headers` is sent none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<ResponseHeader>,
    /// The client addresses served (`DomainLimits::allowed`); empty: anyone.
    /// Only an agent with `AgentHello::limits` gets a route that has some.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed: Vec<String>,
    /// Largest request body, in MiB (`DomainLimits::max_request_mb`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub max_request_mb: Option<u32>,
    /// Where the proxy redirects the requests, instead of sending them to a
    /// port (then 0) or a container; only an agent with
    /// `AgentHello::redirects` gets such a route. Response headers do not
    /// apply to it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub redirect: Option<DomainRedirect>,
    /// With `container` spread over several containers, a cookie set by the
    /// proxy keeps a visitor on the one that served them (`DomainSticky`).
    /// An older agent ignores it and keeps spreading round robin.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sticky: bool,
}

/// The container of a route: the one Compose started for `service` from the
/// project's folder (`working_dir`), or, for the built-in project, in
/// hinoko's own Compose project (`compose_project`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct RouteContainer {
    pub working_dir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub compose_project: Option<String>,
    pub service: String,
}

/// The sign-in gate in front of a route (see `ProjectGate`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct RouteGate {
    /// Paths reached without signing in, each with everything below it.
    pub open_paths: Vec<String>,
    /// Closed to every visitor: no route, no certificate, no answer. The
    /// hub only answers inside its tunnel, and so do protected domains.
    #[serde(default)]
    pub closed: bool,
    /// Closed, but served to the visitors the hub relays from its tunnel
    /// (`ProxyConfig::tunnel`). Sent along with `closed`, which an agent
    /// without the tunnel keeps to.
    #[serde(default)]
    pub tunnel: bool,
}

/// What a server's reverse proxy should be, as the hub wants it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyConfig {
    pub enabled: bool,
    /// Exact names first, then wildcards: the first route matching a request
    /// serves it, so a name wins over the wildcard above it.
    pub routes: Vec<ProxyRoute>,
    /// Where the gate sends a visitor who is not signed in: the hub's gate
    /// entry, with the page asked for in `url`. None: they are refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate_url: Option<String>,
    /// How the routes of `RouteGate::tunnel` are served; none: they stay closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel: Option<ProxyTunnel>,
    /// Caddy writes each request for a routed name to the proxy's output, one
    /// JSON line each (`ProxyOverview::access_log`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub access_log: bool,
    /// Cloudflare's address ranges, sent when a route has allowed addresses:
    /// a request from them comes from the visitor its `CF-Connecting-IP`
    /// header names, which those addresses are matched against.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_proxies: Vec<String>,
    /// Caddy counts the requests of each routed name (its per-host metrics),
    /// and the agent sends what each route served every minute
    /// (`AgentMessage::ProxyTraffic`). An older agent ignores it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub traffic: bool,
    /// Banned addresses: the proxy gives them no answer, on every name,
    /// until each ban's end, even while its agent is away from the hub.
    /// Behind Cloudflare (`trusted_proxies`), the visitor its edge names.
    /// Sent only to an agent that announces `AgentHello::bans`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub banned: Vec<BannedAddress>,
}

/// What the reverse proxy served for one route during a count: the requests
/// for its name, or for the names its wildcard covers that no route of their
/// own serves.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouteTraffic {
    /// The route's name, or wildcard, as the hub sent it.
    pub hostname: String,
    pub requests: u64,
    /// Answers by status class.
    pub status_2xx: u64,
    pub status_3xx: u64,
    pub status_4xx: u64,
    pub status_5xx: u64,
    /// The median and 95th percentile of the time to answer, in
    /// milliseconds, read from Caddy's histogram: an estimate within its
    /// buckets. None without requests.
    pub latency_p50_ms: Option<f64>,
    pub latency_p95_ms: Option<f64>,
    /// Bytes received (requests, headers included) and sent (response bodies).
    pub bytes_in: u64,
    pub bytes_out: u64,
}

/// The paths and clients a route was asked by most often, among the last
/// lines of the access log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct TrafficTop {
    /// The requests of the route among the lines read.
    #[ts(type = "number")]
    pub requests: u64,
    /// When the oldest of those requests was served; none without requests.
    pub since: Option<Timestamp>,
    /// The most asked paths, without their query, the most first.
    pub paths: Vec<TopEntry>,
    /// The clients that asked most, by address, the most first.
    pub clients: Vec<TopEntry>,
}

/// A path or a client, and how many requests it counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct TopEntry {
    pub value: String,
    #[ts(type = "number")]
    pub requests: u64,
}

/// Answer of `GET /api/domains/{id}/history`: a domain's traffic and checks
/// over a period, in equal slots (the period of a `MetricRange`), and its
/// uptime.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DomainHistory {
    /// Whether the traffic of the domain is counted now.
    pub counting: TrafficCounting,
    /// Since when nothing is counted, while `counting` is `Stopped`.
    pub stopped_since: Option<Timestamp>,
    /// The slots with traffic, oldest first; a slot without is left out.
    pub traffic: Vec<TrafficPoint>,
    /// The slots with checks, oldest first; a slot without is left out.
    pub checks: Vec<CheckPoint>,
    pub uptime: Uptime,
}

/// Whether hinoko counts the traffic of a domain, or why not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum TrafficCounting {
    /// Its server's proxy serves it and counts its requests, or will once
    /// its agent connects.
    Counting,
    /// hinoko's reverse proxy does not serve it: its requests go elsewhere.
    NotProxied,
    /// The connected agent of its server is too old to count requests.
    AgentOutdated,
    /// Its server's proxy serves it, but the agent cannot read the proxy's
    /// counters: its requests are not counted for now.
    Stopped,
}

/// What the proxy served for a domain during a slot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct TrafficPoint {
    /// The start of the slot.
    pub ts: Timestamp,
    #[ts(type = "number")]
    pub requests: u64,
    #[ts(type = "number")]
    pub status_2xx: u64,
    #[ts(type = "number")]
    pub status_3xx: u64,
    #[ts(type = "number")]
    pub status_4xx: u64,
    #[ts(type = "number")]
    pub status_5xx: u64,
    /// Time to answer, in milliseconds: the minutes' percentiles weighted by
    /// their requests.
    pub latency_p50_ms: Option<f64>,
    pub latency_p95_ms: Option<f64>,
    #[ts(type = "number")]
    pub bytes_in: u64,
    #[ts(type = "number")]
    pub bytes_out: u64,
}

/// The checks of a domain during a slot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct CheckPoint {
    /// The start of the slot.
    pub ts: Timestamp,
    pub checks: u32,
    /// Those that found it down.
    pub down: u32,
    /// The average time of its HTTPS answers, in milliseconds; none when
    /// nothing answered.
    pub latency_ms: Option<f64>,
}

/// The share of a domain's checks that did not find it down, in percent,
/// over the last 24 hours, 7 days and 30 days; none without a check in that
/// period. Time without checks (the hub stopped) does not count.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct Uptime {
    pub day: Option<f64>,
    pub week: Option<f64>,
    pub month: Option<f64>,
}

/// Answer of `GET /api/domains/{id}/top`: the paths and clients asked most
/// often, when the access log of the domain's server is on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct DomainTop {
    /// The access log of the domain's server is on (`ProxyOverview::access_log`).
    pub access_log: bool,
    /// What its last lines hold; none while the access log is off.
    pub top: Option<TrafficTop>,
}

/// How a server's proxy serves protected routes inside the hub's tunnel. The
/// hub relays the visitors of those names from its tunnel to the proxy,
/// telling who each one is with a PROXY protocol header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyTunnel {
    /// The address the hub's connections come from: PROXY headers are read
    /// from it alone.
    pub relay: String,
    /// The tunnel's subnet (`10.73.0.0/24`): the visitors who are served.
    pub subnet: String,
    /// The certificates of those names, from the hub's own authority: no
    /// public authority is asked for them.
    pub certificates: Vec<TunnelCertificate>,
}

/// A certificate of the hub's authority for one name (or wildcard).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelCertificate {
    pub hostname: String,
    /// PEM.
    pub certificate: String,
    /// PEM (PKCS#8).
    pub key: String,
}

impl std::fmt::Debug for TunnelCertificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelCertificate")
            .field("hostname", &self.hostname)
            .finish_non_exhaustive()
    }
}

/// How a server's reverse proxy is, as its agent sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ProxyStatus {
    pub state: ProxyState,
    /// Why it failed or cannot run; on a running proxy, why the last change
    /// was not applied (it keeps the routes it had).
    pub error: Option<ProxyError>,
    /// The image `hinoko-proxy` runs, when it exists (`caddy:2.11.9`).
    pub image: Option<String>,
    /// Where the routes to a container lead, one per name, once loaded.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub containers: Vec<ContainerRoute>,
}

/// Where the proxy sends the requests of a route to a container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ContainerRoute {
    pub hostname: String,
    pub reach: ContainerReach,
}

fn one_replica() -> u32 {
    1
}

/// Whether the proxy reaches the container of a route, or why it answers
/// `502` instead.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum ContainerReach {
    /// At `address` (IPv4, else IPv6) on its bridge network `network`: the
    /// first of the `replicas` running containers of the service it reaches,
    /// among which the proxy spreads the requests.
    Reached {
        container: String,
        network: String,
        address: String,
        /// One for an agent that does not say.
        #[serde(default = "one_replica")]
        replicas: u32,
    },
    /// No container of the project runs that service, stopped or not.
    Missing,
    /// Its container does not run.
    Stopped { container: String },
    /// Its container is only on networks the server cannot reach (internal,
    /// `host`, `none`, another driver than `bridge`): these.
    Unreachable {
        container: String,
        networks: Vec<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum ProxyState {
    /// The server cannot run it (see `error`): nothing to enable.
    Unavailable,
    /// Not running: disabled.
    Stopped,
    Running,
    /// It should run but does not (see `error`).
    Failed,
}

/// Why a server's reverse proxy failed or cannot run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum ProxyError {
    /// Port 80 or 443 is taken by something else: nothing was started.
    PortsTaken { holders: Vec<PortHolder> },
    /// The agent cannot reach Docker on the server.
    NoDocker,
    /// The agent runs in a container without the server's files
    /// (`HINOKO_HOST_ROOT`), which it shares with the proxy.
    NoHostRoot,
    /// A container named `hinoko-proxy` exists that hinoko did not create.
    NameTaken,
    /// Docker refused or failed to pull, create or start the container.
    Docker { message: String },
    /// Caddy refused the configuration.
    Caddy { message: String },
    /// The container stopped, or keeps restarting: its last output.
    Exited { output: String },
}

/// What listens on a port the reverse proxy needs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct PortHolder {
    pub port: u16,
    /// The container publishing or holding it, when Docker knows one.
    pub container: Option<String>,
    /// The program holding the socket, when it could be found.
    pub process: Option<String>,
    pub pid: Option<u32>,
}

/// A domain of a server's projects, as its reverse proxy sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ProxyDomain {
    pub domain_id: Uuid,
    pub project_id: Uuid,
    pub hostname: String,
    pub port: Option<u16>,
    #[serde(default)]
    pub container: Option<DomainContainer>,
    #[serde(default)]
    pub redirect: Option<DomainRedirect>,
    pub publication: ProxyPublication,
    /// Its project asks for a hinoko sign-in (`ProjectGate`).
    pub protected: bool,
    /// The response headers it sets, in order (`ResponseHeader`).
    #[serde(default)]
    pub headers: Vec<ResponseHeader>,
    /// Who may reach it and how large a request may be.
    #[serde(default)]
    pub limits: DomainLimits,
    /// A visitor stays on the same container of its service (`ProxyRoute::sticky`).
    #[serde(default)]
    pub sticky: bool,
}

/// A server's reverse proxy: `GET` and `PUT /api/servers/{id}/proxy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ProxyOverview {
    pub server_id: Uuid,
    /// Whether hinoko runs it on the server.
    pub enabled: bool,
    /// What the agent last said; none while the server is offline, or until
    /// it answered.
    pub status: Option<ProxyStatus>,
    /// A change was sent to the agent, which has not answered yet.
    pub applying: bool,
    /// The domains of the server's projects: those it serves first, in the
    /// order of its routes, then the others by name.
    pub domains: Vec<ProxyDomain>,
    /// The access log is on for this server: its proxy writes each request
    /// it serves to its output.
    pub access_log: bool,
    /// The access log is on but the connected agent is too old to write it.
    pub access_log_outdated: bool,
    /// The agent is connected but too old to set response headers: domains
    /// with headers are served without them.
    #[serde(default)]
    pub headers_unsupported: bool,
    /// The agent is connected but too old to apply access limits: domains
    /// with limits are closed to everyone (`ProxyPublication::LimitsUnsupported`).
    #[serde(default)]
    pub limits_unsupported: bool,
}

/// Body of `PUT /api/servers/{id}/proxy/access-log`: sending the current
/// value again changes nothing.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ProxyAccessLogSetting {
    pub enabled: bool,
}

/// Body of `PUT /api/servers/{id}/proxy`. Sending the current value again
/// applies it again (to retry after a failure).
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ProxySetting {
    pub enabled: bool,
}

/// Most paths a protected project leaves open.
pub const MAX_OPEN_PATHS: usize = 20;
/// Longest open path.
pub const MAX_OPEN_PATH_LEN: usize = 200;

/// The sign-in gate of a project: `GET` and `PUT /api/projects/{id}/gate`.
/// When enabled, every domain of the project the reverse proxy of its server
/// serves asks for a hinoko sign-in first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ProjectGate {
    pub project_id: Uuid,
    pub enabled: bool,
    /// Paths reached without signing in (`/api/webhooks`), each with
    /// everything below it.
    pub open_paths: Vec<String>,
    /// Where visitors sign in: the hub's public URL (`HINOKO_PUBLIC_URL`).
    /// None: the gate cannot be turned on.
    pub sign_in_url: Option<String>,
    /// The hub only answers inside its tunnel (`HINOKO_VPN_ONLY`): protected
    /// domains are closed to everyone outside it, and opened inside it.
    pub tunnel_only: bool,
    /// Tunnel-only, and the hub cannot reach the project's server through
    /// the tunnel (no VPN peer, and not the hub's own machine): its protected
    /// domains stay closed to everyone.
    #[serde(default)]
    pub tunnel_closed: bool,
    /// Tunnel-only and protected: the project's domains that no zone of the
    /// tunnel covers (`TunnelZones`). They stay closed to everyone, tunnel
    /// included.
    #[serde(default)]
    pub outside_zones: Vec<String>,
    /// The agent of the project's server is connected and too old for the
    /// gate (tunnel-only: for serving it inside the tunnel): until it is
    /// updated, its proxy leaves protected domains out (keeps them closed).
    pub agent_outdated: bool,
    /// The agent of the project's server is connected and too old for access
    /// tokens (`GateToken`): until it is updated, requests with one are
    /// treated like requests without a session.
    #[serde(default)]
    pub tokens_outdated: bool,
}

/// Body of `PUT /api/projects/{id}/gate`.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct GateSetting {
    pub enabled: bool,
    /// Kept as given when valid: absolute paths, without `*`, query or `..`.
    #[serde(default)]
    pub open_paths: Vec<String>,
}

/// Most access tokens a project has.
pub const MAX_GATE_TOKENS: usize = 100;
/// Longest name of an access token, in characters.
pub const MAX_GATE_TOKEN_NAME: usize = 64;

/// An access token of a protected project, in
/// `GET /api/projects/{id}/gate/tokens`: a request carrying it in
/// `GATE_TOKEN_HEADER` gets through the gate like a signed-in browser. Only
/// its hash is kept; revoking deletes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct GateToken {
    pub id: Uuid,
    /// What it is for; unique in the project. The app gets it as the user,
    /// `token:<name>`.
    pub name: String,
    pub created_at: Timestamp,
    /// Who created it; none once their account is gone.
    pub created_by: Option<String>,
    /// None: it never expires.
    pub expires_at: Option<Timestamp>,
    pub last_used_at: Option<Timestamp>,
}

/// Body of `POST /api/projects/{id}/gate/tokens`.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct NewGateToken {
    pub name: String,
    /// In the future; none: it never expires.
    #[serde(default)]
    pub expires_at: Option<Timestamp>,
}

/// Answer of creating an access token: the token is shown this once.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct GateTokenSecret {
    pub token: GateToken,
    /// `hk_` and 64 hex digits (`GATE_TOKEN_PREFIX`).
    pub secret: String,
}

/// One sign-in attempt of the journal, in `GET /api/security/sign-ins`.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct SignInAttempt {
    pub at: Timestamp,
    /// The username that was tried (truncated), never the password.
    pub username: String,
    /// The client address, as the sign-in limit counts it.
    pub client: String,
    /// The `User-Agent` header, truncated.
    pub user_agent: Option<String>,
    pub success: bool,
    /// What the attempt was about: the password, or the second factor that
    /// follows a right password.
    pub step: SignInStep,
    /// A sign-in through a project's gate: the project, while it exists,
    /// and the protected domain signed in to.
    pub project_id: Option<Uuid>,
    pub host: Option<String>,
}

/// A client address currently refused for too many failed sign-ins.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ThrottledClient {
    pub client: String,
    pub failures: u32,
    /// Seconds until the address may try again.
    pub retry_after_secs: u32,
}

/// Answer of `GET /api/security/sign-ins`.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct SignInJournal {
    /// The latest attempts, newest first.
    pub attempts: Vec<SignInAttempt>,
    pub throttled: Vec<ThrottledClient>,
}

/// A session of any account, in `GET /api/security/sessions`.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AccountSession {
    pub id: Uuid,
    pub username: String,
    pub created_at: Timestamp,
    pub last_seen_at: Timestamp,
    pub expires_at: Timestamp,
    pub device: Option<String>,
    /// The session making this request.
    pub current: bool,
}

/// The agent token of a server, in `GET /api/security/tokens`. The token
/// itself is never stored, only its hash.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AgentTokenInfo {
    pub server_name: String,
    pub created_at: Timestamp,
    pub rotated_at: Option<Timestamp>,
    pub revoked_at: Option<Timestamp>,
    /// The last time an agent connected with it; `None` if never since issued or rotated.
    pub last_used: Option<Timestamp>,
}

/// Answer of `GET /api/security/hardening`: how the hub is configured.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct Hardening {
    /// The session cookie is only sent over HTTPS: `HINOKO_SECURE_COOKIE`,
    /// on by default with an `https` `HINOKO_PUBLIC_URL`.
    pub secure_cookie: bool,
    /// `HINOKO_TRUST_PROXY`: the client address is read from `X-Forwarded-For`.
    pub trust_proxy: bool,
}

/// An app that signs in with hinoko accounts: an OpenID Connect client, in
/// `GET /api/oidc/apps`. Its id is its client id.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct OidcApp {
    pub id: Uuid,
    pub name: String,
    /// Runs in the browser: it has no secret and must use PKCE.
    pub public: bool,
    /// Where accounts are sent back after signing in; matched exactly.
    pub redirect_uris: Vec<String>,
    /// Where the app may send accounts back after signing out of hinoko.
    pub post_logout_redirect_uris: Vec<String>,
    /// The app gets refresh tokens, to stay signed in past its access token.
    pub refresh_tokens: bool,
    /// Where the hub POSTs a logout token when a hub session the app was signed
    /// in from ends (OpenID Connect Back-Channel Logout).
    pub backchannel_logout_uri: Option<String>,
    /// The logout token must carry the `sid` claim.
    pub backchannel_logout_session_required: bool,
    pub project_id: Option<Uuid>,
    /// A disabled app cannot sign anyone in; its tokens are revoked.
    pub enabled: bool,
    pub created_at: Timestamp,
    pub secret_rotated_at: Option<Timestamp>,
    /// The last time it signed someone in or used a token.
    pub last_used_at: Option<Timestamp>,
}

/// Answer of `GET /api/oidc/apps`.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct OidcApps {
    /// The issuer, from `HINOKO_PUBLIC_URL`; `None` while the provider is off.
    pub issuer: Option<String>,
    pub apps: Vec<OidcApp>,
}

/// Body of `POST /api/oidc/apps`.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct NewOidcApp {
    pub name: String,
    pub public: bool,
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub post_logout_redirect_uris: Vec<String>,
    #[serde(default)]
    pub refresh_tokens: bool,
    #[serde(default)]
    pub backchannel_logout_uri: Option<String>,
    #[serde(default)]
    pub backchannel_logout_session_required: bool,
    #[serde(default)]
    pub project_id: Option<Uuid>,
}

/// Body of `PUT /api/oidc/apps/{id}`: everything but whether the app is
/// public, which stays as created.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct OidcAppUpdate {
    pub name: String,
    pub redirect_uris: Vec<String>,
    pub post_logout_redirect_uris: Vec<String>,
    pub refresh_tokens: bool,
    #[serde(default)]
    pub backchannel_logout_uri: Option<String>,
    #[serde(default)]
    pub backchannel_logout_session_required: bool,
    pub project_id: Option<Uuid>,
    pub enabled: bool,
}

/// Answer of creating an app or replacing its secret: the secret is shown
/// this once, only its hash is kept. `None` for a public app.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct OidcAppSecret {
    pub app: OidcApp,
    pub client_secret: Option<String>,
}

/// What an app holds for an account, given in one of its hub sessions, in
/// `GET /api/security/app-tokens`. Signing that session out revokes it.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AppToken {
    pub id: Uuid,
    pub app_id: Uuid,
    pub app_name: String,
    pub username: String,
    /// The device of the hub session the app was signed in from.
    pub device: Option<String>,
    pub created_at: Timestamp,
    pub last_used_at: Timestamp,
    /// It includes a refresh token.
    pub refresh: bool,
}

/// A token an MCP client reads the hub with, as its account would (`/mcp`):
/// in `GET /api/me/mcp-tokens`, and every account's in
/// `GET /api/security/mcp-tokens`.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct McpToken {
    pub id: Uuid,
    pub name: String,
    pub username: String,
    pub created_at: Timestamp,
    pub last_used_at: Option<Timestamp>,
}

/// Body of `POST /api/me/mcp-tokens`: the account's password confirms it.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct NewMcpToken {
    pub name: String,
    pub password: String,
}

/// Answer of creating an MCP token: the token is shown this once, only its
/// hash is kept.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct McpTokenSecret {
    pub token: McpToken,
    pub secret: String,
}

/// Answer of `GET /api/settings`: hub-wide settings.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct Settings {
    /// `None` until one is chosen: the UI shows its own default.
    pub workspace_name: Option<String>,
    /// How long metrics are kept before being deleted.
    pub metrics_retention_days: u32,
    pub metrics_retention_min_days: u32,
    pub metrics_retention_max_days: u32,
    /// Every account must have two-factor authentication.
    pub require_two_factor: bool,
    /// Thresholds of the alerts (`AlertThresholds`).
    pub alerts: AlertThresholds,
}

/// When the alerts that have a threshold open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AlertThresholds {
    /// A server is offline for longer than this many minutes.
    pub offline_minutes: u32,
    /// A server's disk is fuller than this percentage.
    pub disk_percent: u32,
    /// More than this percentage of a domain's requests are answered with a
    /// server error (5xx).
    #[serde(default = "default_error_percent")]
    pub error_percent: u32,
    /// A server had no successful vulnerability scan for longer than this
    /// many days; none turns that alert off.
    #[serde(default = "default_scan_overdue_days")]
    pub scan_overdue_days: Option<u32>,
}

fn default_error_percent() -> u32 {
    5
}

fn default_scan_overdue_days() -> Option<u32> {
    Some(30)
}

/// Body of `PATCH /api/settings`: only the fields present change.
#[derive(Debug, Clone, Default, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct SettingsUpdate {
    /// `null` (or blank) goes back to the default name.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    #[ts(optional)]
    pub workspace_name: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub metrics_retention_days: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub require_two_factor: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub alerts: Option<AlertThresholds>,
}

/// An account, in `GET /api/users`.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct Member {
    pub id: Uuid,
    pub username: String,
    pub created_at: Timestamp,
    /// Last request of any of its sessions; `None` when it has none left.
    pub last_active: Option<Timestamp>,
    /// The signed-in account itself.
    pub current: bool,
    /// The account has two-factor authentication on.
    pub two_factor: bool,
    pub role: AccountRole,
    /// The projects whose sign-in a member may pass; empty for an
    /// administrator, who passes them all.
    pub projects: Vec<Uuid>,
}

/// Body of `POST /api/users`: a new account, its initial password and what
/// it may do.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct NewMember {
    pub username: String,
    pub password: String,
    pub role: AccountRole,
    /// For a member: the projects whose sign-in it may pass. Ignored for an
    /// administrator.
    #[serde(default)]
    pub projects: Vec<Uuid>,
}

/// Body of `PUT /api/users/{id}/access`: what another account may do. Taking
/// rights away signs it out everywhere.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct MemberAccess {
    pub role: AccountRole,
    /// For a member: the projects whose sign-in it may pass. Ignored for an
    /// administrator.
    #[serde(default)]
    pub projects: Vec<Uuid>,
}

/// Body of `DELETE /api/users/{id}`: the signed-in user's own password.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct MemberDeletion {
    pub password: String,
}

/// An agent's version, in `GET /api/settings/about`.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AgentVersion {
    pub server_id: Uuid,
    pub name: String,
    pub version: String,
    pub online: bool,
    /// Older than the hub.
    pub outdated: bool,
}

/// Answer of `GET /api/settings/about`.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct About {
    pub hub_version: String,
    pub agents: Vec<AgentVersion>,
}

/// How serious an alert is, from the least: a notification channel gets the
/// alerts from its minimum severity up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum AlertSeverity {
    Info,
    Warning,
    Critical,
}

impl AlertSeverity {
    pub const ALL: [Self; 3] = [Self::Info, Self::Warning, Self::Critical];

    /// The name stored in the database and sent over the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.as_str() == name)
    }
}

/// A condition the hub watches for. An alert opens when it starts and
/// resolves when it ends; there is one open alert per kind and subject.
///
/// The `details` of an alert, per kind:
/// - `ServerOffline`: `last_seen`, when the hub last heard from its agent;
/// - `DiskFull`: `percent`, how full the disk is (whole number);
/// - `CertExpiring`: `expires_at`;
/// - `DeploymentFailed`: `deployment_id`, and `error` when there is one;
/// - `BackupStale`: `frequency` (`daily` or `weekly`), and `last_success`
///   when the project was ever backed up;
/// - `SecurityCheckFailed`: `check`, the `SecurityCheckId` that failed;
/// - `DiskFilling`: `days`, the days left before it is full (at least 1);
/// - `OomKill`: `count`, the kills within the hour, and of the last one
///   `at`, and `process` and `container` when known;
/// - `CpuSteal`: `percent`, the average share stolen (whole number);
/// - `AttackSpike`: `count`, the attempts of the last hour, and `usual`, the
///   hourly average of the 7 days before (whole numbers).
///
/// Times are RFC 3339, in UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum AlertKind {
    /// About a server: its agent is disconnected for longer than the threshold.
    ServerOffline,
    /// About a server: its disk is fuller than the threshold.
    DiskFull,
    /// About a domain: its last check found it down.
    DomainDown,
    /// About a domain: its certificate, or its origin's behind a CDN,
    /// expires within 14 days.
    CertExpiring,
    /// About a project: its last deployment failed.
    DeploymentFailed,
    /// About a project with a backup schedule: no backup succeeded for
    /// twice its interval.
    BackupStale,
    /// About a check of a server's security checklist: it failed. One alert
    /// per server and check.
    SecurityCheckFailed,
    /// About a server: its disk is full within 7 days, at the trend of the
    /// last 7.
    DiskFilling,
    /// About a server: its kernel killed a process for lack of memory
    /// within the hour.
    OomKill,
    /// About a server: the hypervisor took a large share of its CPU time
    /// over the last 15 minutes.
    CpuSteal,
    /// About a domain: more of its requests than the threshold were answered
    /// with a server error (5xx) over the last minutes.
    DomainErrors,
    /// About a location of a server (its system, an image, a project): a
    /// vulnerability there is in CISA's catalog of exploited ones.
    VulnerabilityExploited,
    /// About a location of a server: a critical vulnerability there has a
    /// fixed version out.
    VulnerabilityCritical,
    /// About a server: far more attempts to get in within the last hour than
    /// usual.
    AttackSpike,
    /// About a server: no vulnerability scan succeeded there for longer than
    /// the threshold.
    ScanOverdue,
}

impl AlertKind {
    pub const ALL: [Self; 15] = [
        Self::ServerOffline,
        Self::DiskFull,
        Self::DomainDown,
        Self::CertExpiring,
        Self::DeploymentFailed,
        Self::BackupStale,
        Self::SecurityCheckFailed,
        Self::DiskFilling,
        Self::OomKill,
        Self::CpuSteal,
        Self::DomainErrors,
        Self::VulnerabilityExploited,
        Self::VulnerabilityCritical,
        Self::AttackSpike,
        Self::ScanOverdue,
    ];

    /// The name stored in the database and sent over the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ServerOffline => "server_offline",
            Self::DiskFull => "disk_full",
            Self::DomainDown => "domain_down",
            Self::CertExpiring => "cert_expiring",
            Self::DeploymentFailed => "deployment_failed",
            Self::BackupStale => "backup_stale",
            Self::SecurityCheckFailed => "security_check_failed",
            Self::DiskFilling => "disk_filling",
            Self::OomKill => "oom_kill",
            Self::CpuSteal => "cpu_steal",
            Self::DomainErrors => "domain_errors",
            Self::VulnerabilityExploited => "vulnerability_exploited",
            Self::VulnerabilityCritical => "vulnerability_critical",
            Self::AttackSpike => "attack_spike",
            Self::ScanOverdue => "scan_overdue",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == name)
    }

    pub fn severity(self) -> AlertSeverity {
        match self {
            Self::ServerOffline | Self::DomainDown | Self::VulnerabilityExploited => {
                AlertSeverity::Critical
            }
            Self::DiskFull
            | Self::CertExpiring
            | Self::DeploymentFailed
            | Self::BackupStale
            | Self::SecurityCheckFailed
            | Self::DiskFilling
            | Self::OomKill
            | Self::CpuSteal
            | Self::DomainErrors
            | Self::VulnerabilityCritical
            | Self::AttackSpike
            | Self::ScanOverdue => AlertSeverity::Warning,
        }
    }

    /// Whether the hub keeps a context when it opens (`IncidentContext`),
    /// and it may be analyzed: the hub knows where to look for its cause.
    pub fn investigated(self) -> bool {
        matches!(
            self,
            Self::DeploymentFailed
                | Self::DomainErrors
                | Self::DomainDown
                | Self::OomKill
                | Self::DiskFull
                | Self::DiskFilling
                | Self::ServerOffline
        )
    }
}

/// An alert, in `GET /api/alerts` and the live event stream. Names are kept
/// as they were when it opened, like in the activity journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct Alert {
    pub id: Uuid,
    pub kind: AlertKind,
    pub severity: AlertSeverity,
    /// The server it is about, or the server of its project.
    pub server_id: Option<Uuid>,
    pub server: Option<String>,
    /// The project it is about, or the project of its domain.
    pub project_id: Option<Uuid>,
    pub project: Option<String>,
    /// The domain it is about.
    pub domain_id: Option<Uuid>,
    pub domain: Option<String>,
    /// What the message needs, per kind (see `AlertKind`).
    pub details: std::collections::BTreeMap<String, String>,
    pub opened_at: Timestamp,
    /// None while it is open.
    pub resolved_at: Option<Timestamp>,
}

/// Where a notification channel sends alerts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum ChannelKind {
    /// A JSON `POST` to a URL.
    Webhook,
    /// A topic of an ntfy server.
    Ntfy,
    /// A Discord webhook.
    Discord,
    /// A Telegram chat, through a bot.
    Telegram,
}

impl ChannelKind {
    pub const ALL: [Self; 4] = [Self::Webhook, Self::Ntfy, Self::Discord, Self::Telegram];

    /// The name stored in the database and sent over the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Webhook => "webhook",
            Self::Ntfy => "ntfy",
            Self::Discord => "discord",
            Self::Telegram => "telegram",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == name)
    }
}

/// A workspace's notification channel, in `GET /api/notification-channels`.
/// Its secrets (URL, token) are never sent back once saved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct NotificationChannel {
    pub id: Uuid,
    pub name: String,
    pub kind: ChannelKind,
    /// It gets the alerts of this severity and above.
    pub min_severity: AlertSeverity,
    /// Where it sends, without its secrets: the host of its URL, or the
    /// Telegram chat.
    pub target: String,
    pub created_at: Timestamp,
}

/// Body of `POST /api/notification-channels`. Which fields a kind needs:
/// `url` for a webhook, ntfy (the topic's URL) and Discord; `token` for
/// Telegram (the bot's token) and, optional, ntfy (an access token);
/// `chat_id` for Telegram.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct NewNotificationChannel {
    pub name: String,
    pub kind: ChannelKind,
    pub min_severity: AlertSeverity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub chat_id: Option<String>,
}

/// Body of `PATCH /api/notification-channels/{id}`: only the fields present
/// change. Its secrets cannot: delete it and add it again.
#[derive(Debug, Clone, Default, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct NotificationChannelUpdate {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub min_severity: Option<AlertSeverity>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_compose_project_is_optional() {
        let hello = |extra: &str| {
            format!(
                r#"{{"name":"n","hostname":"h","os":"Linux","ip":null,"cpu_cores":1,"memory_total":1,"disk_total":1,"agent_version":"0.1.0"{extra}}}"#
            )
        };
        // An older agent does not send it.
        let old: AgentHello = serde_json::from_str(&hello("")).unwrap();
        assert_eq!(old.compose_project, None);
        let new: AgentHello =
            serde_json::from_str(&hello(r#","compose_project":"hinoko""#)).unwrap();
        assert_eq!(new.compose_project.as_deref(), Some("hinoko"));
    }

    #[test]
    fn plain_folders_are_unknown_to_older_peers() {
        // An older agent does not announce them, nor report them.
        let hello: AgentHello = serde_json::from_str(
            r#"{"name":"n","hostname":"h","os":"Linux","ip":null,"cpu_cores":1,"memory_total":1,"disk_total":1,"agent_version":"0.2.1"}"#,
        )
        .unwrap();
        assert!(!hello.folders);
        let old: ProjectReport =
            serde_json::from_str(r#"{"id":"00000000-0000-4000-8000-000000000001","repo":null}"#)
                .unwrap();
        assert_eq!(old.folder, None);
        // A missing project says nothing an older hub would not expect.
        let missing = ProjectReport {
            id: old.id,
            repo: None,
            folder: None,
        };
        assert!(!serde_json_like(&missing).contains("folder"));
        let request = AgentRequest::InspectFolder {
            path: "/srv/site".into(),
        };
        assert_eq!(
            serde_json_like(&request),
            r#"{"kind":"inspect_folder","path":"/srv/site"}"#
        );
    }

    #[test]
    fn checked_projects_are_unknown_to_older_peers() {
        // An older agent reports every project after each scan, and says
        // nothing of the others.
        let old: AgentMessage =
            serde_json::from_str(r#"{"type":"projects","projects":[]}"#).unwrap();
        assert!(matches!(old, AgentMessage::Projects { checked, .. } if checked.is_empty()));
        // Nothing checked: nothing an older hub would not expect.
        let quiet = AgentMessage::Projects {
            projects: Vec::new(),
            checked: Vec::new(),
        };
        assert_eq!(
            serde_json::to_string(&quiet).unwrap(),
            r#"{"type":"projects","projects":[]}"#
        );
        let id = Uuid::from_u128(1);
        let told = AgentMessage::Projects {
            projects: Vec::new(),
            checked: vec![id],
        };
        let json = serde_json::to_string(&told).unwrap();
        assert!(
            matches!(serde_json::from_str(&json).unwrap(), AgentMessage::Projects { checked, .. } if checked == [id])
        );
    }

    #[test]
    fn response_headers_are_optional_for_old_peers() {
        let hello = r#"{"name":"n","hostname":"h","os":"Linux","ip":null,"cpu_cores":1,"memory_total":1,"disk_total":1,"agent_version":"0.2.1"}"#;
        assert!(!serde_json::from_str::<AgentHello>(hello).unwrap().headers);
        // A route without headers says nothing of them; an old agent reads it.
        let route = ProxyRoute {
            hostname: "a.example.com".into(),
            port: 8080,
            gate: None,
            container: None,
            headers: Vec::new(),
            allowed: Vec::new(),
            max_request_mb: None,
            redirect: None,
            sticky: false,
        };
        assert!(!serde_json::to_string(&route).unwrap().contains("headers"));
        let old = r#"{"hostname":"a.example.com","port":8080}"#;
        assert_eq!(serde_json::from_str::<ProxyRoute>(old).unwrap(), route);
    }

    #[test]
    fn limits_travel_only_when_set_and_old_agents_say_nothing_of_them() {
        let hello = r#"{"name":"n","hostname":"h","os":"Linux","ip":null,"cpu_cores":1,"memory_total":1,"disk_total":1,"agent_version":"0.3.0"}"#;
        assert!(!serde_json::from_str::<AgentHello>(hello).unwrap().limits);
        let mut route = ProxyRoute {
            hostname: "a.example.com".into(),
            port: 8080,
            gate: None,
            container: None,
            headers: Vec::new(),
            allowed: Vec::new(),
            max_request_mb: None,
            redirect: None,
            sticky: false,
        };
        assert_eq!(
            serde_json_like(&route),
            r#"{"hostname":"a.example.com","port":8080}"#
        );
        route.allowed = vec!["203.0.113.0/24".into(), "2001:db8::1".into()];
        route.max_request_mb = Some(10);
        assert_eq!(
            serde_json_like(&route),
            r#"{"hostname":"a.example.com","port":8080,"allowed":["203.0.113.0/24","2001:db8::1"],"max_request_mb":10}"#
        );
        // An older hub sends neither: anyone, no limit.
        let config: ProxyConfig = serde_json::from_str(
            r#"{"enabled":true,"routes":[{"hostname":"a.example.com","port":1}]}"#,
        )
        .unwrap();
        assert!(config.trusted_proxies.is_empty());
        assert!(config.routes[0].allowed.is_empty());
        assert_eq!(config.routes[0].max_request_mb, None);
        // A domain stored before them has none.
        let limits: DomainLimits =
            serde_json::from_str(r#"{"allowed":[],"max_request_mb":null}"#).unwrap();
        assert!(limits.is_empty());
    }

    #[test]
    fn a_redirect_travels_only_when_set_and_old_agents_say_nothing_of_it() {
        let hello = r#"{"name":"n","hostname":"h","os":"Linux","ip":null,"cpu_cores":1,"memory_total":1,"disk_total":1,"agent_version":"0.3.0"}"#;
        assert!(!serde_json::from_str::<AgentHello>(hello).unwrap().redirects);
        let mut route = ProxyRoute {
            hostname: "www.example.com".into(),
            port: 0,
            gate: None,
            container: None,
            headers: Vec::new(),
            allowed: Vec::new(),
            max_request_mb: None,
            redirect: None,
            sticky: false,
        };
        assert_eq!(
            serde_json_like(&route),
            r#"{"hostname":"www.example.com","port":0}"#
        );
        route.redirect = Some(DomainRedirect {
            to: "https://example.com/".into(),
            permanent: true,
            keep_path: true,
        });
        assert_eq!(
            serde_json_like(&route),
            r#"{"hostname":"www.example.com","port":0,"redirect":{"to":"https://example.com/","permanent":true,"keep_path":true}}"#
        );
        // A body or a domain from before redirects has none.
        let body: DomainPort = serde_json::from_str(r#"{"port":8080}"#).unwrap();
        assert!(body.redirect.is_none());
        let body: NewDomains = serde_json::from_str(r#"{"hostnames":"a.example.com"}"#).unwrap();
        assert!(body.redirect.is_none());
    }

    #[test]
    fn agent_message_is_tagged() {
        let msg = AgentMessage::Metrics(MetricSample {
            ts: Timestamp::from_unix_seconds(0).unwrap(),
            cpu: 12.5,
            mem_used: 1,
            disk_used: 2,
            net_rx: 3,
            net_tx: 4,
            uptime_secs: 5,
            load1: Some(0.5),
            ..MetricSample::default()
        });
        let json = serde_json_like(&msg);
        assert!(json.contains(r#""type":"metrics""#), "{json}");
    }

    #[test]
    fn a_sample_of_an_older_agent_has_no_pressure_figures() {
        let old = r#"{"type":"metrics","ts":"2026-01-01T00:00:00Z","cpu":1.5,"mem_used":1,
            "disk_used":2,"net_rx":3,"net_tx":4,"uptime_secs":5}"#;
        let AgentMessage::Metrics(sample) = serde_json::from_str(old).unwrap() else {
            panic!("not a sample");
        };
        assert_eq!(sample.uptime_secs, 5);
        assert!(sample.load1.is_none() && sample.steal.is_none() && sample.swap_used.is_none());
    }

    #[test]
    fn hub_requests_are_tagged() {
        let msg = HubMessage::Request {
            id: 7,
            request: AgentRequest::ListDir {
                path: "/srv".into(),
            },
        };
        assert_eq!(
            serde_json_like(&msg),
            r#"{"type":"request","id":7,"request":{"kind":"list_dir","path":"/srv"}}"#
        );
        let reply: AgentMessage = serde_json::from_str(
            r#"{"type":"reply","id":7,"reply":{"kind":"error","code":"not_found","message":"x"}}"#,
        )
        .unwrap();
        assert!(matches!(
            reply,
            AgentMessage::Reply {
                id: 7,
                reply: AgentReply::Error {
                    code: AgentError::NotFound,
                    ..
                },
                error: None,
            }
        ));
    }

    #[test]
    fn new_error_codes_reach_older_hubs_as_their_fallback() {
        let reply = AgentMessage::reply(
            3,
            AgentReply::Error {
                code: AgentError::UnsafeRepository,
                message: "x".into(),
            },
        );
        let json = serde_json_like(&reply);
        assert_eq!(
            json,
            r#"{"type":"reply","id":3,"reply":{"kind":"error","code":"not_a_repository","message":"x"},"error":"unsafe_repository"}"#
        );
        // An older hub reads the fallback; this one the exact code.
        let read = |json: &str| match serde_json::from_str::<AgentMessage>(json).unwrap() {
            AgentMessage::Reply { reply, error, .. } => match reply.with_error(error) {
                AgentReply::Error { code, .. } => code,
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        };
        assert_eq!(read(&json), AgentError::UnsafeRepository);
        // A code this hub doesn't know leaves the fallback.
        let newer = json.replace("unsafe_repository", "from_the_future");
        assert_eq!(read(&newer), AgentError::NotARepository);
        // A code every hub knows goes as is, with nothing apart.
        let known = AgentMessage::reply(
            4,
            AgentReply::Error {
                code: AgentError::NotFound,
                message: "x".into(),
            },
        );
        assert!(!serde_json_like(&known).contains(r#""error":"#));
        assert_eq!(read(&serde_json_like(&known)), AgentError::NotFound);
        // No scanner: older hubs read `NotFound`, as before.
        let missing = serde_json_like(&AgentMessage::reply(
            5,
            AgentReply::Error {
                code: AgentError::NoScanner,
                message: "x".into(),
            },
        ));
        assert!(missing.contains(r#""code":"not_found""#));
        assert_eq!(read(&missing), AgentError::NoScanner);
        // The codes of AI workspaces and deployments.
        for (code, older) in [
            (AgentError::NoWorkspace, "not_found"),
            (AgentError::WorkspaceStopped, "docker"),
            (AgentError::NothingToCommit, "git"),
            (AgentError::PushRejected, "git"),
            (AgentError::DeployRunning, "other"),
        ] {
            let json = serde_json_like(&AgentMessage::reply(
                6,
                AgentReply::Error {
                    code,
                    message: "x".into(),
                },
            ));
            assert!(json.contains(&format!(r#""code":"{older}""#)), "{json}");
            assert_eq!(read(&json), code);
        }
    }

    #[test]
    fn workspaces_travel_only_to_agents_that_run_them() {
        let hello = r#"{"name":"n","hostname":"h","os":"Linux","ip":null,"cpu_cores":1,"memory_total":1,"disk_total":1,"agent_version":"0.4.3"}"#;
        assert!(
            !serde_json::from_str::<AgentHello>(hello)
                .unwrap()
                .workspaces
        );
        let open = |attach| HubMessage::TerminalOpen {
            session: Uuid::nil(),
            cols: 80,
            rows: 24,
            container: Some("hinoko-workspace-1".into()),
            attach,
        };
        // A plain container terminal reads as before.
        assert!(!serde_json_like(&open(None)).contains("attach"));
        let json = serde_json_like(&open(Some(WorkspaceSession::Agent)));
        assert!(
            json.ends_with(r#""container":"hinoko-workspace-1","attach":"agent"}"#),
            "{json}"
        );
        assert!(matches!(
            serde_json::from_str(&json).unwrap(),
            HubMessage::TerminalOpen {
                attach: Some(WorkspaceSession::Agent),
                ..
            }
        ));
        let request = HubMessage::Request {
            id: 7,
            request: AgentRequest::RemoveWorkspace {
                workspace: Uuid::nil(),
                delete_files: true,
            },
        };
        assert_eq!(
            serde_json_like(&request),
            r#"{"type":"request","id":7,"request":{"kind":"remove_workspace","workspace":"00000000-0000-0000-0000-000000000000","delete_files":true}}"#
        );
    }

    #[test]
    fn a_scan_says_one_off_only_when_it_is() {
        let scan = |one_off| {
            serde_json::to_value(AgentRequest::ScanVulnerabilities {
                projects: Vec::new(),
                one_off,
                exploited: Vec::new(),
            })
            .unwrap()
        };
        assert!(scan(false).get("one_off").is_none());
        assert_eq!(scan(true)["one_off"], true);
        // A request of an older hub scans in the scanner alone.
        let mut older = scan(false);
        older.as_object_mut().unwrap().remove("one_off");
        assert!(matches!(
            serde_json::from_value(older).unwrap(),
            AgentRequest::ScanVulnerabilities { one_off: false, .. }
        ));
    }

    #[test]
    fn a_scan_says_what_is_exploited_only_when_it_is_known() {
        let scan = |exploited: &[&str]| {
            serde_json::to_value(AgentRequest::ScanVulnerabilities {
                projects: Vec::new(),
                one_off: false,
                exploited: exploited.iter().map(|&id| id.into()).collect(),
            })
            .unwrap()
        };
        assert_eq!(
            scan(&["CVE-2024-3094"])["exploited"],
            serde_json::json!(["CVE-2024-3094"])
        );
        // Like the request of an older hub, which names none.
        let unknown = scan(&[]);
        assert!(unknown.get("exploited").is_none());
        let AgentRequest::ScanVulnerabilities { exploited, .. } =
            serde_json::from_value(unknown).unwrap()
        else {
            panic!("not a scan");
        };
        assert!(exploited.is_empty());

        // An older agent does not say how many findings it left out.
        let location: ScannedLocation = serde_json::from_value(serde_json::json!({
            "location": {"kind": "host"}, "error": null, "os": null, "packages": 1, "findings": [],
        }))
        .unwrap();
        assert_eq!(location.left_out, 0);
    }

    #[test]
    fn container_messages_are_tagged() {
        let msg = HubMessage::Request {
            id: 3,
            request: AgentRequest::Container {
                container: "web".into(),
                action: ContainerAction::Restart,
            },
        };
        assert_eq!(
            serde_json_like(&msg),
            r#"{"type":"request","id":3,"request":{"kind":"container","container":"web","action":"restart"}}"#
        );
        assert_eq!(
            serde_json_like(&HubMessage::StopLogs { stream: 9 }),
            r#"{"type":"stop_logs","stream":9}"#
        );
        let ended: AgentMessage =
            serde_json::from_str(r#"{"type":"logs_ended","stream":9,"reason":"stopped"}"#).unwrap();
        assert!(matches!(
            ended,
            AgentMessage::LogsEnded {
                stream: 9,
                reason: LogsEnd::Stopped
            }
        ));
        assert_eq!(
            serde_json_like(&ContainerLogEvent::Ended {
                reason: LogsEnd::NoDocker
            }),
            r#"{"type":"ended","reason":"no_docker"}"#
        );
    }

    #[test]
    fn terminals_count_as_enabled_unless_said_otherwise() {
        let hello = r#"{"name":"n","hostname":"h","os":"Linux","ip":null,"cpu_cores":1,"memory_total":1,"disk_total":1,"agent_version":"0.3.0"}"#;
        // An older agent says nothing: its terminal is on.
        assert!(serde_json::from_str::<AgentHello>(hello).unwrap().terminal);
        let off = hello.replace(
            r#""agent_version":"0.3.0""#,
            r#""agent_version":"0.3.0","terminal":false"#,
        );
        assert!(!serde_json::from_str::<AgentHello>(&off).unwrap().terminal);
        let status: AuthStatus =
            serde_json::from_str(r#"{"setup_required":false,"user":null}"#).unwrap();
        assert!(status.terminal);
    }

    #[test]
    fn container_tools_travel_only_to_agents_that_have_them() {
        let hello = r#"{"name":"n","hostname":"h","os":"Linux","ip":null,"cpu_cores":1,"memory_total":1,"disk_total":1,"agent_version":"0.3.0"}"#;
        assert!(
            !serde_json::from_str::<AgentHello>(hello)
                .unwrap()
                .container_tools
        );
        // The server's terminal says nothing of containers: an older agent
        // reads it as before.
        let server = HubMessage::TerminalOpen {
            session: Uuid::nil(),
            cols: 80,
            rows: 24,
            container: None,
            attach: None,
        };
        assert_eq!(
            serde_json_like(&server),
            r#"{"type":"terminal_open","session":"00000000-0000-0000-0000-000000000000","cols":80,"rows":24}"#
        );
        let shell = HubMessage::TerminalOpen {
            session: Uuid::nil(),
            cols: 80,
            rows: 24,
            container: Some("web".into()),
            attach: None,
        };
        assert!(serde_json_like(&shell).ends_with(r#""rows":24,"container":"web"}"#));
        for (request, json) in [
            (
                AgentRequest::ContainerStats,
                r#"{"kind":"container_stats"}"#,
            ),
            (
                AgentRequest::RemoveContainer {
                    container: "web".into(),
                },
                r#"{"kind":"remove_container","container":"web"}"#,
            ),
            (AgentRequest::PruneImages, r#"{"kind":"prune_images"}"#),
        ] {
            assert_eq!(serde_json_like(&request), json);
        }
        let stats: AgentReply = serde_json::from_str(
            r#"{"kind":"container_stats","stats":[{"id":"a1","name":"web","cpu":12.5,"memory":1048576,"memory_limit":2097152}]}"#,
        )
        .unwrap();
        assert!(
            matches!(stats, AgentReply::ContainerStats { stats } if stats[0].cpu == Some(12.5))
        );
        let pruned: AgentReply =
            serde_json::from_str(r#"{"kind":"images_pruned","pruned":{"space":42}}"#).unwrap();
        assert!(
            matches!(pruned, AgentReply::ImagesPruned { pruned } if pruned == PrunedImages { space: 42 })
        );
        let running: AgentReply =
            serde_json::from_str(r#"{"kind":"error","code":"container_running","message":"x"}"#)
                .unwrap();
        assert!(matches!(
            running,
            AgentReply::Error {
                code: AgentError::ContainerRunning,
                ..
            }
        ));
    }

    #[test]
    fn proxy_messages_are_tagged() {
        let msg = HubMessage::Request {
            id: 4,
            request: AgentRequest::Proxy {
                config: ProxyConfig {
                    enabled: true,
                    routes: vec![ProxyRoute {
                        hostname: "*.example.com".into(),
                        port: 8080,
                        gate: None,
                        container: None,
                        headers: Vec::new(),
                        allowed: Vec::new(),
                        max_request_mb: None,
                        redirect: None,
                        sticky: false,
                    }],
                    gate_url: None,
                    tunnel: None,
                    access_log: false,
                    trusted_proxies: Vec::new(),
                    traffic: false,
                    banned: Vec::new(),
                },
            },
        };
        assert_eq!(
            serde_json_like(&msg),
            r#"{"type":"request","id":4,"request":{"kind":"proxy","config":{"enabled":true,"routes":[{"hostname":"*.example.com","port":8080}]}}}"#
        );
        let status = ProxyStatus {
            state: ProxyState::Failed,
            error: Some(ProxyError::PortsTaken {
                holders: vec![PortHolder {
                    port: 80,
                    container: None,
                    process: Some("nginx".into()),
                    pid: Some(12),
                }],
            }),
            image: None,
            containers: Vec::new(),
        };
        let json = serde_json_like(&AgentMessage::ProxyStatus { seq: 2, status });
        assert_eq!(
            json,
            r#"{"type":"proxy_status","seq":2,"status":{"state":"failed","error":{"kind":"ports_taken","holders":[{"port":80,"container":null,"process":"nginx","pid":12}]},"image":null}}"#
        );
        let reply: AgentMessage = serde_json::from_str(
            r#"{"type":"reply","id":4,"reply":{"kind":"proxy","seq":1,"status":{"state":"running","error":{"kind":"no_docker"},"image":"caddy:2"}}}"#,
        )
        .unwrap();
        assert!(matches!(
            reply,
            AgentMessage::Reply {
                reply: AgentReply::Proxy {
                    seq: 1,
                    status: ProxyStatus {
                        state: ProxyState::Running,
                        error: Some(ProxyError::NoDocker),
                        ..
                    }
                },
                ..
            }
        ));
    }

    #[test]
    fn gate_messages_are_tagged_and_older_peers_still_read() {
        let route = ProxyRoute {
            hostname: "app.example.com".into(),
            port: 8080,
            gate: Some(RouteGate {
                open_paths: vec!["/health".into()],
                closed: false,
                tunnel: false,
            }),
            container: None,
            headers: Vec::new(),
            allowed: Vec::new(),
            max_request_mb: None,
            redirect: None,
            sticky: false,
        };
        assert_eq!(
            serde_json_like(&route),
            r#"{"hostname":"app.example.com","port":8080,"gate":{"open_paths":["/health"],"closed":false,"tunnel":false}}"#
        );
        // An older hub says nothing of the tunnel: closed stays closed.
        let gate: RouteGate = serde_json::from_str(r#"{"open_paths":[],"closed":true}"#).unwrap();
        assert!(gate.closed && !gate.tunnel);
        // An older hub sends neither the gate nor its entry.
        let config: ProxyConfig = serde_json::from_str(
            r#"{"enabled":true,"routes":[{"hostname":"a.example.com","port":1}]}"#,
        )
        .unwrap();
        assert_eq!(config.routes[0].gate, None);
        assert_eq!(config.gate_url, None);
        assert_eq!(config.tunnel, None);
        // An older agent does not say it has the gate.
        let hello: AgentHello = serde_json::from_str(
            r#"{"name":"n","hostname":"h","os":"Linux","ip":null,"cpu_cores":1,"memory_total":1,"disk_total":1,"agent_version":"0.1.0"}"#,
        )
        .unwrap();
        assert!(!hello.gate);
        assert!(!hello.tunnel);
        assert!(!hello.gate_tokens);

        let token = AgentMessage::Gate {
            id: 6,
            query: GateQuery::Token {
                host: "api.example.com".into(),
                token: "hk_t".into(),
            },
        };
        assert_eq!(
            serde_json_like(&token),
            r#"{"type":"gate","id":6,"query":{"kind":"token","host":"api.example.com","token":"hk_t"}}"#
        );

        let ask = AgentMessage::Gate {
            id: 5,
            query: GateQuery::Check {
                host: "app.example.com".into(),
                token: "t".into(),
            },
        };
        assert_eq!(
            serde_json_like(&ask),
            r#"{"type":"gate","id":5,"query":{"kind":"check","host":"app.example.com","token":"t"}}"#
        );
        let answer: HubMessage = serde_json::from_str(
            r#"{"type":"gate","id":5,"answer":{"kind":"allowed","username":"ada"}}"#,
        )
        .unwrap();
        assert!(matches!(
            answer,
            HubMessage::Gate {
                id: 5,
                answer: GateAnswer::Allowed { .. }
            }
        ));
    }

    #[test]
    fn container_routes_and_their_reach_travel_only_when_there_are_some() {
        let route = ProxyRoute {
            hostname: "app.example.com".into(),
            port: 8080,
            gate: None,
            container: Some(RouteContainer {
                working_dir: "/srv/app".into(),
                compose_project: None,
                service: "web".into(),
            }),
            headers: Vec::new(),
            allowed: Vec::new(),
            max_request_mb: None,
            redirect: None,
            sticky: false,
        };
        assert_eq!(
            serde_json_like(&route),
            r#"{"hostname":"app.example.com","port":8080,"container":{"working_dir":"/srv/app","service":"web"}}"#
        );
        // An older agent says nothing of containers, nor of where they are.
        let hello: AgentHello = serde_json::from_str(
            r#"{"name":"n","hostname":"h","os":"Linux","ip":null,"cpu_cores":1,"memory_total":1,"disk_total":1,"agent_version":"0.2.1"}"#,
        )
        .unwrap();
        assert!(!hello.containers);
        let status: ProxyStatus =
            serde_json::from_str(r#"{"state":"running","error":null,"image":"caddy:2"}"#).unwrap();
        assert!(status.containers.is_empty());
        assert!(!serde_json_like(&status).contains("containers"));

        let status = ProxyStatus {
            containers: vec![
                ContainerRoute {
                    hostname: "app.example.com".into(),
                    reach: ContainerReach::Reached {
                        container: "app-web-1".into(),
                        network: "app_default".into(),
                        address: "172.18.0.5".into(),
                        replicas: 3,
                    },
                },
                ContainerRoute {
                    hostname: "db.example.com".into(),
                    reach: ContainerReach::Unreachable {
                        container: "app-db-1".into(),
                        networks: vec!["backend".into()],
                    },
                },
            ],
            ..status
        };
        let json = serde_json_like(&status);
        assert!(
            json.ends_with(r#""containers":[{"hostname":"app.example.com","reach":{"kind":"reached","container":"app-web-1","network":"app_default","address":"172.18.0.5","replicas":3}},{"hostname":"db.example.com","reach":{"kind":"unreachable","container":"app-db-1","networks":["backend"]}}]}"#),
            "{json}"
        );
        assert_eq!(serde_json::from_str::<ProxyStatus>(&json).unwrap(), status);
        // An older agent counts no containers: one.
        let old: ContainerReach = serde_json::from_str(
            r#"{"kind":"reached","container":"a","network":"n","address":"172.18.0.5"}"#,
        )
        .unwrap();
        assert!(matches!(old, ContainerReach::Reached { replicas: 1, .. }));

        // A domain's target: a port, or a container, never both (the hub checks).
        let body: DomainPort =
            serde_json::from_str(r#"{"port":null,"container":{"service":"web","port":80}}"#)
                .unwrap();
        assert_eq!(
            body.container,
            Some(DomainContainer {
                service: "web".into(),
                port: 80
            })
        );
        let body: DomainPort = serde_json::from_str(r#"{"port":8080}"#).unwrap();
        assert_eq!((body.port, body.container), (Some(8080), None));
    }

    #[test]
    fn access_log_is_sent_when_on_and_older_peers_still_read() {
        let config = ProxyConfig {
            access_log: true,
            ..ProxyConfig::default()
        };
        assert_eq!(
            serde_json_like(&config),
            r#"{"enabled":false,"routes":[],"access_log":true}"#
        );
        // Off, the message is the one an older agent already reads.
        assert_eq!(
            serde_json_like(&ProxyConfig::default()),
            r#"{"enabled":false,"routes":[]}"#
        );
        let older: ProxyConfig = serde_json::from_str(r#"{"enabled":true,"routes":[]}"#).unwrap();
        assert!(!older.access_log);
        // An older agent does not say it can write the log.
        let hello: AgentHello = serde_json::from_str(
            r#"{"name":"n","hostname":"h","os":"Linux","ip":null,"cpu_cores":1,"memory_total":1,"disk_total":1,"agent_version":"0.1.0"}"#,
        )
        .unwrap();
        assert!(!hello.access_log);
    }

    #[test]
    fn bans_are_sent_to_agents_that_apply_them_and_older_peers_still_read() {
        let config = ProxyConfig {
            banned: vec![BannedAddress {
                address: "203.0.113.7".into(),
                until: "2026-12-14T10:00:00Z".parse().unwrap(),
            }],
            ..ProxyConfig::default()
        };
        assert_eq!(
            serde_json_like(&config),
            r#"{"enabled":false,"routes":[],"banned":[{"address":"203.0.113.7","until":"2026-12-14T10:00:00Z"}]}"#
        );
        let older: ProxyConfig = serde_json::from_str(r#"{"enabled":true,"routes":[]}"#).unwrap();
        assert!(older.banned.is_empty());
        // An older agent does not say it applies bans: it gets none.
        let hello: AgentHello = serde_json::from_str(
            r#"{"name":"n","hostname":"h","os":"Linux","ip":null,"cpu_cores":1,"memory_total":1,"disk_total":1,"agent_version":"0.1.0"}"#,
        )
        .unwrap();
        assert!(!hello.bans);

        let request = HubMessage::Request {
            id: 9,
            request: AgentRequest::Bans {
                bans: vec![BannedAddress {
                    address: "2001:db8::7".into(),
                    until: "2026-12-15T10:00:00Z".parse().unwrap(),
                }],
            },
        };
        assert_eq!(
            serde_json::to_value(&request).unwrap(),
            serde_json::json!({
                "type": "request",
                "id": 9,
                "request": {
                    "kind": "bans",
                    "bans": [{ "address": "2001:db8::7", "until": "2026-12-15T10:00:00Z" }],
                },
            })
        );
        let reply = AgentMessage::reply(
            9,
            AgentReply::Bans {
                firewall: FirewallStatus::Failed {
                    message: "nft: not found".into(),
                },
            },
        );
        assert_eq!(
            serde_json::to_value(&reply).unwrap(),
            serde_json::json!({
                "type": "reply",
                "id": 9,
                "reply": {
                    "kind": "bans",
                    "firewall": { "state": "failed", "message": "nft: not found" },
                },
            })
        );
    }

    #[test]
    fn traffic_is_asked_and_told_and_older_peers_still_read() {
        let config = ProxyConfig {
            traffic: true,
            ..ProxyConfig::default()
        };
        assert_eq!(
            serde_json_like(&config),
            r#"{"enabled":false,"routes":[],"traffic":true}"#
        );
        let older: ProxyConfig = serde_json::from_str(r#"{"enabled":true,"routes":[]}"#).unwrap();
        assert!(!older.traffic);
        let hello: AgentHello = serde_json::from_str(
            r#"{"name":"n","hostname":"h","os":"Linux","ip":null,"cpu_cores":1,"memory_total":1,"disk_total":1,"agent_version":"0.1.0"}"#,
        )
        .unwrap();
        assert!(!hello.traffic);

        let told = AgentMessage::ProxyTraffic {
            minute: "2026-12-14T10:00:00Z".parse().unwrap(),
            routes: vec![RouteTraffic {
                hostname: "app.example.com".into(),
                requests: 3,
                status_2xx: 2,
                status_3xx: 0,
                status_4xx: 0,
                status_5xx: 1,
                latency_p50_ms: Some(2.5),
                latency_p95_ms: None,
                bytes_in: 10,
                bytes_out: 20,
            }],
        };
        let json = serde_json_like(&told);
        assert!(json.starts_with(r#"{"type":"proxy_traffic","minute":"2026-12-14T10:00:00Z","#));
        let back: AgentMessage = serde_json::from_str(&json).unwrap();
        assert!(
            matches!(back, AgentMessage::ProxyTraffic { routes, .. } if routes[0].status_5xx == 1)
        );
        let stopped = AgentMessage::ProxyCounting {
            stopped_since: Some("2026-12-14T10:00:02Z".parse().unwrap()),
        };
        assert_eq!(
            serde_json_like(&stopped),
            r#"{"type":"proxy_counting","stopped_since":"2026-12-14T10:00:02Z"}"#
        );

        let asked = AgentRequest::ProxyTop {
            hostname: "*.example.com".into(),
        };
        assert_eq!(
            serde_json_like(&asked),
            r#"{"kind":"proxy_top","hostname":"*.example.com"}"#
        );
        // Thresholds saved before the server error alert get its default.
        let thresholds: AlertThresholds =
            serde_json::from_str(r#"{"offline_minutes":5,"disk_percent":90}"#).unwrap();
        assert_eq!(thresholds.error_percent, 5);
    }

    #[test]
    fn terminal_bytes_travel_as_base64() {
        let msg = HubMessage::TerminalInput {
            session: Uuid::nil(),
            data: vec![0, 0x1b, b'[', 0xff],
        };
        let json = serde_json_like(&msg);
        assert_eq!(
            json,
            r#"{"type":"terminal_input","session":"00000000-0000-0000-0000-000000000000","data":"ABtb/w=="}"#
        );
        let back: HubMessage = serde_json::from_str(&json).unwrap();
        assert!(
            matches!(back, HubMessage::TerminalInput { data, .. } if data == [0, 0x1b, b'[', 0xff])
        );
        let bad = r#"{"type":"terminal_output","session":"00000000-0000-0000-0000-000000000000","data":"not base64!"}"#;
        assert!(serde_json::from_str::<AgentMessage>(bad).is_err());
    }

    #[test]
    fn terminal_web_messages_are_tagged() {
        let resize: TerminalCommand =
            serde_json::from_str(r#"{"type":"resize","cols":80,"rows":24}"#).unwrap();
        assert_eq!(resize, TerminalCommand::Resize { cols: 80, rows: 24 });
        let ack: TerminalCommand = serde_json::from_str(r#"{"type":"ack"}"#).unwrap();
        assert_eq!(ack, TerminalCommand::Ack);
        let ended = TerminalEvent::Ended {
            reason: TerminalEnd::ServerOffline,
            exit_code: None,
            detail: None,
        };
        assert_eq!(
            serde_json_like(&ended),
            r#"{"type":"ended","reason":"server_offline","exit_code":null,"detail":null}"#
        );
    }

    #[test]
    fn container_names_cannot_escape_the_api() {
        for ok in ["web", "hinoko-hub-1", "app_db.1", "4f1c2a9b8e7d"] {
            assert!(is_container_name(ok), "{ok}");
        }
        for bad in [
            "",
            "..",
            ".x",
            "-x",
            "a/b",
            "a?b",
            "a b",
            "é",
            &"x".repeat(129),
        ] {
            assert!(!is_container_name(bad), "{bad}");
        }
    }

    #[test]
    fn range_uses_short_names() {
        assert_eq!(serde_json_like(&MetricRange::Day), r#""24h""#);
    }

    #[test]
    fn profile_update_tells_null_from_missing() {
        let update: ProfileUpdate = serde_json::from_str(r#"{"locale":null}"#).unwrap();
        assert_eq!(update.locale, Some(None));
        assert_eq!(update.username, None);
        let update: ProfileUpdate = serde_json::from_str(r#"{"username":"a"}"#).unwrap();
        assert_eq!(update.locale, None);
        let update: ProfileUpdate = serde_json::from_str(r#"{"locale":"fr"}"#).unwrap();
        assert_eq!(update.locale, Some(Some("fr".into())));
        let update: ProfileUpdate =
            serde_json::from_str(r#"{"date_format":"ymd","time_format":null}"#).unwrap();
        assert_eq!(update.date_format, Some(Some(DateFormat::Ymd)));
        assert_eq!(update.time_format, Some(None));
        assert!(serde_json::from_str::<ProfileUpdate>(r#"{"time_format":"h36"}"#).is_err());
    }

    #[test]
    fn domain_checks_stored_before_cdns_still_read() {
        let stored = r#"{"checked_at":"2026-12-01T10:00:00Z","addresses":["203.0.113.5"],"points_to_server":true,"dns_error":null,"https":null,"certificate":null}"#;
        let check: DomainCheck = serde_json::from_str(stored).unwrap();
        assert_eq!((check.cdn, check.origin), (None, None));

        let behind = DomainCheck {
            cdn: Some(Cdn::Cloudflare),
            origin: Some(OriginCheck {
                addresses: vec!["203.0.113.5".into()],
                https: HttpsCheck {
                    status: Some(200),
                    error: None,
                    latency_ms: Some(12),
                },
                certificate: None,
            }),
            ..check
        };
        let json = serde_json_like(&behind);
        assert!(json.contains(r#""cdn":"cloudflare""#), "{json}");
        assert_eq!(serde_json::from_str::<DomainCheck>(&json).unwrap(), behind);
        assert_eq!(
            serde_json_like(&DomainProblem::OriginCertExpiring),
            r#""origin_cert_expiring""#
        );
        assert_eq!(
            serde_json_like(&DomainProblem::OriginBlocked),
            r#""origin_blocked""#
        );
    }

    fn serde_json_like<T: Serialize>(value: &T) -> String {
        serde_json::to_string(value).unwrap()
    }
}
