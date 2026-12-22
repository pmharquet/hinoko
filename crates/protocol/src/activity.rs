//! Wire types of the activity journal.

use serde::{Deserialize, Serialize};
use ts_rs::TS;
use uuid::Uuid;

use crate::Timestamp;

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
