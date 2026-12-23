//! Messages the hub and the agents exchange over the agent's WebSocket.

use serde::{Deserialize, Serialize};
use ts_rs::TS;
use uuid::Uuid;

#[cfg(doc)]
use crate::TERMINAL_WINDOW;
use crate::{
    AttackEvent, AutoRestart, BackupStep, BannedAddress, CheckoutTarget, CommitInfo,
    ContainerAction, ContainerInfo, ContainerStats, DatabaseAnswer, DatabaseAsk, DatabaseContainer,
    DatabaseLocation, DatabaseLogin, DatabaseSource, DirListing, DiskReport, FirewallStatus,
    FolderInfo, FolderOnly, GateAnswer, GateQuery, LogLine, LogsEnd, MetricSample, NetworkFacts,
    OomKill, ProjectDiskReport, ProjectReport, ProjectTrack, ProxyConfig, ProxyStatus,
    PrunedImages, RemoteRefs, RepoInfo, RouteTraffic, ScanProject, ScannerStatus, SecurityReport,
    SshLog, Timestamp, TrafficTop, UsageReport, VulnerabilityScan, WatchedProject, WorkspaceDiff,
    WorkspaceInfo, WorkspaceSession, WorkspaceSpec, WorkspaceStatus, enabled,
};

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
    /// there; reports progress as `BackupProgress`. Refused with
    /// `AgentError::DeployRunning` while a restore replaces the folder or one
    /// of the volumes.
    Backup {
        backup: Uuid,
        project: Uuid,
        path: String,
        stack: bool,
    },
    /// Puts the folder at `path` back as it is in `archive`. With `stack`, also
    /// its volumes, the folder's running containers stopped meanwhile. Refused
    /// with `AgentError::BackupRunning` while a backup reads one of them.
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
    /// its end (`BannedAddress::left_ms`), and of no other address: the whole list each time. Applied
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
    /// A backup still reads the folder or one of the volumes a restore would
    /// replace. Older hubs get `Other`.
    BackupRunning,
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
            Self::DeployRunning | Self::BackupRunning => Self::Other,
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
