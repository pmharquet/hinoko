//! Wire types of the AI analysis of alerts: the provider the hub calls, an
//! OpenAI-compatible API, and the limits it keeps to (`/api/ai`). Only the
//! hub talks to the provider. It never sends the API key back.

use serde::{Deserialize, Serialize};
use ts_rs::TS;
use uuid::Uuid;

use crate::{
    ActivityEntry, Alert, AlertSeverity, CommitInfo, ContainerHealth, ContainerState,
    DeploymentError, DeploymentStatus, DomainStatus, LogLine, Timestamp,
};

/// Answer of `GET /api/ai`. Off until turned on: nothing is sent while it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AiSettings {
    pub enabled: bool,
    /// The provider's API, e.g. `https://api.openai.com/v1`: the hub posts
    /// to `<base_url>/chat/completions`.
    pub base_url: Option<String>,
    pub model: Option<String>,
    /// An API key is saved. A local model may need none.
    pub has_api_key: bool,
    /// Alerts of this severity and above are analyzed when they open; none:
    /// only on demand.
    pub auto_min_severity: Option<AlertSeverity>,
    /// The language of automatic analyses: a locale of the web UI (`en`,
    /// `fr`, `zh-CN`…).
    pub language: String,
    /// Tokens the analyses may use per day and per calendar month, in UTC.
    pub daily_tokens: u32,
    pub monthly_tokens: u32,
    /// Most tokens one analysis may send, and ask back.
    pub max_input_tokens: u32,
    pub max_output_tokens: u32,
    /// Tokens used today and this month, sent and received: as the provider
    /// counted them, or as the hub estimated when it counted none.
    #[ts(type = "number")]
    pub used_today: u64,
    #[ts(type = "number")]
    pub used_this_month: u64,
    /// Public addresses in what is sent are replaced with pseudonyms
    /// (`ip-1`, `ip-2`…), the same address with the same one per analysis.
    pub pseudonymize_ips: bool,
    /// Projects nothing is sent about: their alerts and deployments are not
    /// analyzed, and their containers, logs and events are left out of a
    /// server's analysis.
    pub excluded_projects: Vec<Uuid>,
}

/// Body of `PATCH /api/ai`: only the fields present change. `null` (or a
/// blank text) clears `base_url`, `model`, `api_key` and `auto_min_severity`.
/// Turning it on needs a base URL and a model.
#[derive(Debug, Clone, Default, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AiSettingsUpdate {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub enabled: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::present"
    )]
    #[ts(optional)]
    pub base_url: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::present"
    )]
    #[ts(optional)]
    pub model: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::present"
    )]
    #[ts(optional)]
    pub api_key: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::present"
    )]
    #[ts(optional)]
    pub auto_min_severity: Option<Option<AlertSeverity>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub language: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub daily_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub monthly_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub max_input_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub max_output_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub pseudonymize_ips: Option<bool>,
    /// Replaces the whole list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub excluded_projects: Option<Vec<Uuid>>,
}

/// Answer of `POST /api/ai/test`: the provider answered a short request with
/// a JSON object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AiTest {
    /// The model that answered, as the provider names it.
    pub model: String,
    /// How long the answer took.
    pub millis: u32,
    /// The tokens it used, sent and received.
    pub tokens: u32,
}

/// What the hub kept around an alert when it opened, or around a deployment
/// when it was analyzed: bounded excerpts, redacted. A later redeploy does
/// not erase it. Each list keeps its order: an analysis' evidence points at
/// its items by position (`AiEvidence`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct IncidentContext {
    pub captured_at: Timestamp,
    /// The failed deployment.
    #[serde(default)]
    pub deployment: Option<ContextDeployment>,
    /// The project's commits, newest first: those since the last successful
    /// deployment when `commits_since_success`, else the latest few.
    #[serde(default)]
    pub commits: Vec<CommitInfo>,
    #[serde(default)]
    pub commits_since_success: bool,
    #[serde(default)]
    pub containers: Vec<ContextContainer>,
    /// The last lines of the relevant containers' logs.
    #[serde(default)]
    pub logs: Vec<ContextLog>,
    /// The server's metrics over the hour before, in slots, oldest first.
    #[serde(default)]
    pub metrics: Vec<ContextMetric>,
    /// What the domain served, minute by minute, oldest first.
    #[serde(default)]
    pub traffic: Vec<ContextTraffic>,
    /// The domain's last checks, oldest first.
    #[serde(default)]
    pub checks: Vec<ContextCheck>,
    /// The server's out-of-memory kills of the hour before, oldest first.
    #[serde(default)]
    pub oom_kills: Vec<ContextOomKill>,
    /// The journal of the server and project before, oldest first.
    #[serde(default)]
    pub events: Vec<ActivityEntry>,
    /// What could not be kept.
    #[serde(default)]
    pub gaps: Vec<ContextGap>,
}

/// A deployment, as an incident's context keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ContextDeployment {
    pub id: Uuid,
    pub status: DeploymentStatus,
    pub target: Option<String>,
    pub started_at: Timestamp,
    pub finished_at: Option<Timestamp>,
    pub error: Option<DeploymentError>,
    /// The command that failed, and its exit code.
    pub command: Option<String>,
    pub exit_code: Option<i32>,
    /// The commit it ended on, when known.
    pub commit: Option<String>,
    /// The last lines of its output.
    pub log: Vec<String>,
    /// The number of the first of those lines in the whole output, from 1.
    pub log_from: u32,
    /// The project's last successful deployment before it, if any.
    pub last_success_at: Option<Timestamp>,
    pub last_success_commit: Option<String>,
}

/// A container, as an incident's context keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ContextContainer {
    pub name: String,
    pub image: String,
    pub state: ContainerState,
    pub health: Option<ContainerHealth>,
    pub exit_code: Option<i32>,
    pub restart_count: u32,
    pub started_at: Option<Timestamp>,
    pub finished_at: Option<Timestamp>,
    /// The project it belongs to, if any.
    pub project_id: Option<Uuid>,
}

/// The last lines of a container's log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ContextLog {
    pub container: String,
    pub project_id: Option<Uuid>,
    pub lines: Vec<LogLine>,
}

/// A slot of a server's metrics: averages, and the most memory and disk used.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ContextMetric {
    /// When the slot begins.
    pub at: Timestamp,
    /// Percentages of the server's CPU, memory, disk and swap.
    pub cpu: f32,
    pub memory: f32,
    pub disk: f32,
    pub swap: Option<f32>,
    pub load1: Option<f32>,
    pub iowait: Option<f32>,
}

/// What a domain served in a minute.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ContextTraffic {
    pub minute: Timestamp,
    #[ts(type = "number")]
    pub requests: u64,
    #[ts(type = "number")]
    pub status_4xx: u64,
    #[ts(type = "number")]
    pub status_5xx: u64,
    pub latency_p95_ms: Option<f64>,
}

/// A check of a domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ContextCheck {
    pub at: Timestamp,
    pub status: DomainStatus,
    pub latency_ms: Option<u32>,
}

/// A process the kernel killed for lack of memory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ContextOomKill {
    pub at: Timestamp,
    pub process: Option<String>,
    pub container: Option<String>,
}

/// What an incident's context could not keep.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum ContextGap {
    /// The server's agent was offline: no containers, logs or commits.
    ServerOffline,
    /// The agent could not list the containers, or there is no Docker.
    Containers,
    /// Some logs could not be read.
    Logs,
    /// The commits could not be read.
    Commits,
}

/// Answer of `GET /api/alerts/{id}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AlertDetail {
    pub alert: Alert,
    /// What was kept when it opened; none for the kinds that keep nothing,
    /// and for alerts opened before.
    pub context: Option<IncidentContext>,
    /// The analyses asked for, newest first.
    pub analyses: Vec<AiAnalysis>,
    /// The actions applied from its analyses' proposals.
    #[serde(default)]
    pub applied: Vec<AiActionRun>,
}

/// Body of `POST /api/alerts/{id}/analyze` and
/// `POST /api/deployments/{id}/analyze`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AnalyzeRequest {
    /// The locale to write it in; the settings' language when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub language: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum AiAnalysisStatus {
    Running,
    Done,
    /// No answer: the provider failed, the request was too large, the hub
    /// restarted. The alert is untouched.
    Failed,
}

/// An analysis of an alert or a failed deployment by the AI provider.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AiAnalysis {
    pub id: Uuid,
    pub alert_id: Option<Uuid>,
    pub deployment_id: Option<Uuid>,
    pub status: AiAnalysisStatus,
    /// Who asked; none once their account is gone.
    pub requested_by: Option<String>,
    /// Started by the hub when the alert opened, not by an account.
    pub automatic: bool,
    pub language: String,
    /// The model that answered, as the provider names it.
    pub model: Option<String>,
    pub created_at: Timestamp,
    pub finished_at: Option<Timestamp>,
    /// Tokens sent and received.
    pub tokens: Option<u32>,
    /// With `Done`.
    pub findings: Option<AiFindings>,
    /// With `Failed`: what went wrong.
    pub error: Option<String>,
    pub feedback: Option<AiFeedback>,
}

/// What an analysis found, as the hub checked it. Every text is the model's,
/// shown as plain text.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AiFindings {
    /// It brings something the alert does not say: a cause backed by
    /// evidence, or a concrete step. When false, no cause was found: the
    /// cause, evidence and steps are empty.
    pub relevant: bool,
    /// The probable cause; only with evidence.
    pub cause: Option<String>,
    pub confidence: Option<AiConfidence>,
    /// What backs the cause: items of the context, which the hub found.
    pub evidence: Vec<AiEvidence>,
    pub next_steps: Vec<String>,
    /// What the model could not check from what was sent.
    pub unchecked: Vec<String>,
    /// Actions an administrator may apply with a click: only from the fixed
    /// list the hub offered, on the alert's subject. None for a deployment
    /// analyzed on its own.
    #[serde(default)]
    pub actions: Vec<AiProposal>,
}

/// What an analysis may propose: nothing else. Never a restore, a deletion
/// of data, a change of domains or settings, a terminal or a shell command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum AiAction {
    /// A stopped container of the alert's project or server.
    StartContainer,
    /// A running container of the alert's project or server.
    RestartContainer,
    /// The project's deployment commands again, on its current version.
    Redeploy,
    /// The project back to the release it ran before the current one.
    Rollback,
    /// The server's images that no container uses.
    PruneImages,
    /// A backup of the project now.
    Backup,
    VulnerabilityScan,
    SecurityCheck,
    /// An address seen in what was sent, banned on every server.
    BanAddress,
}

impl AiAction {
    pub const ALL: [Self; 9] = [
        Self::StartContainer,
        Self::RestartContainer,
        Self::Redeploy,
        Self::Rollback,
        Self::PruneImages,
        Self::Backup,
        Self::VulnerabilityScan,
        Self::SecurityCheck,
        Self::BanAddress,
    ];

    /// The name stored in the database and sent over the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StartContainer => "start_container",
            Self::RestartContainer => "restart_container",
            Self::Redeploy => "redeploy",
            Self::Rollback => "rollback",
            Self::PruneImages => "prune_images",
            Self::Backup => "backup",
            Self::VulnerabilityScan => "vulnerability_scan",
            Self::SecurityCheck => "security_check",
            Self::BanAddress => "ban_address",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.as_str() == name)
    }
}

/// An action an analysis proposes, as the hub resolved it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AiProposal {
    pub action: AiAction,
    /// What it acts on, from the hub's own list: a container's name, the
    /// release to go back to, an address. None when it is the alert's server
    /// or project.
    pub target: Option<String>,
    /// Why, in the model's words: plain text.
    pub why: String,
}

/// An action applied from a proposal, with `POST
/// /api/ai/analyses/{id}/actions/{index}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AiActionRun {
    pub analysis_id: Uuid,
    /// The proposal's position in the analysis' `actions`.
    pub index: u32,
    pub action: AiAction,
    pub target: Option<String>,
    /// Who applied it; none once their account is gone.
    pub applied_by: Option<String>,
    pub applied_at: Timestamp,
    pub outcome: AiActionOutcome,
}

/// Whether the alert's condition ended after an action, as the alert rules
/// found it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum AiActionOutcome {
    /// The alert is still open, and the hub still watches it.
    Checking,
    /// The alert resolved after the action.
    Ended,
    /// The alert was still open a while after the action.
    Open,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum AiConfidence {
    Low,
    Medium,
    High,
}

/// An item of the context an analysis rests on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AiEvidence {
    pub part: ContextPart,
    /// Its position in its list (`IncidentContext`), from 0.
    pub index: u32,
    /// The line of a log, from 0, or of the deployment's output, from
    /// `ContextDeployment::log_from`.
    pub line: Option<u32>,
    /// What it points at, as sent: a log line, a commit's summary…
    pub quote: String,
    /// What the model says it shows.
    pub note: String,
}

/// A list of an `IncidentContext`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum ContextPart {
    Deployment,
    Commit,
    Container,
    Log,
    Metric,
    Traffic,
    Check,
    OomKill,
    Event,
}

impl ContextPart {
    pub const ALL: [Self; 9] = [
        Self::Deployment,
        Self::Commit,
        Self::Container,
        Self::Log,
        Self::Metric,
        Self::Traffic,
        Self::Check,
        Self::OomKill,
        Self::Event,
    ];

    /// Its name in the references of a prompt (`log-0-12`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deployment => "deployment",
            Self::Commit => "commit",
            Self::Container => "container",
            Self::Log => "log",
            Self::Metric => "metric",
            Self::Traffic => "traffic",
            Self::Check => "check",
            Self::OomKill => "oom",
            Self::Event => "event",
        }
    }
}

/// A thumb up or down on an analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum AiFeedback {
    Up,
    Down,
}

/// Body of `PUT /api/ai/analyses/{id}/feedback`: none takes it back.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AiFeedbackUpdate {
    pub feedback: Option<AiFeedback>,
}

/// Answer of `GET /api/ai/analyses/{id}/sent`: exactly what was sent to the
/// provider, redacted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct AiSent {
    pub system: String,
    pub user: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tells_a_cleared_field_from_an_absent_one() {
        let update: AiSettingsUpdate =
            serde_json::from_str(r#"{"api_key": null, "auto_min_severity": "critical"}"#).unwrap();
        assert_eq!(update.api_key, Some(None));
        assert_eq!(
            update.auto_min_severity,
            Some(Some(AlertSeverity::Critical))
        );
        assert_eq!(update.base_url, None);
        assert_eq!(update.enabled, None);
    }
}
