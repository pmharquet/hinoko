//! Wire types of the sign-in gate of protected domains, and its fixed names.

use serde::{Deserialize, Serialize};
use ts_rs::TS;
use uuid::Uuid;

use crate::Timestamp;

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
