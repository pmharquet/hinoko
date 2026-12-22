//! Wire types of the apps that sign in with hinoko (OpenID Connect) and of the
//! MCP tokens.

use serde::{Deserialize, Serialize};
use ts_rs::TS;
use uuid::Uuid;

use crate::Timestamp;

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
