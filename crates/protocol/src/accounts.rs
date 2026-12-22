//! Wire types of the accounts: sign-in and its journal, sessions, preferences,
//! and what an administrator manages.

use serde::{Deserialize, Serialize};
use ts_rs::TS;
use uuid::Uuid;

use crate::{SignInStep, Timestamp, enabled, present};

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
