//! Wire types of two-factor authentication (TOTP).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Which second step a sign-in waits for: the answer of `POST /api/auth/login`
/// when the password was right but the sign-in is not over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum SecondFactorStep {
    /// A code of the authenticator app, or a recovery code.
    Code,
    /// The account has no second factor yet and the workspace requires one:
    /// it must be set up before the sign-in goes on.
    Setup,
}

/// Answer of `POST /api/auth/login` (status `202`) when no session was
/// created yet. The pending state travels in an `HttpOnly` cookie.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct SignInChallenge {
    pub step: SecondFactorStep,
}

/// Body of the endpoints that check a code: a code of the authenticator app
/// (6 digits) or, where the endpoint accepts one, a recovery code.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct CodeInput {
    pub code: String,
}

/// Body of the actions that need the password and a current code (turning
/// two-factor authentication off, new recovery codes).
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct PasswordAndCode {
    pub password: String,
    pub code: String,
}

/// Answer of `GET /api/me/2fa`.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct TwoFactorStatus {
    pub enabled: bool,
    pub enabled_at: Option<DateTime<Utc>>,
    /// Recovery codes not used yet.
    pub recovery_codes_left: u32,
    /// The workspace requires every account to have it: it cannot be turned off.
    pub required: bool,
}

/// Body of `POST /api/me/2fa/setup`: the account's password, so that a stolen
/// session cannot add its own authenticator.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct TwoFactorEnrollment {
    pub password: String,
}

/// What an authenticator app needs, from `POST /api/me/2fa/setup`. The secret
/// is shown again at each setup, until a first code confirms it.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct TwoFactorSetup {
    /// The secret in base32, to type when the QR code cannot be scanned.
    pub secret: String,
    /// The `otpauth://` link the QR code holds.
    pub uri: String,
    /// The QR code as an SVG image.
    pub qr_svg: String,
}

/// The recovery codes, shown only once (the hub keeps their hashes).
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct RecoveryCodes {
    pub codes: Vec<String>,
}

/// Body of `POST /api/users/{id}/2fa/reset`, which removes another account's
/// two-factor authentication.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct TwoFactorReset {
    /// The signed-in user's own password.
    pub password: String,
}

/// Which step of the sign-in an attempt of the journal was at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum SignInStep {
    Password,
    SecondFactor,
}

impl SignInStep {
    /// The value stored in the database.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::SecondFactor => "second_factor",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value {
            "second_factor" => Self::SecondFactor,
            _ => Self::Password,
        }
    }
}
