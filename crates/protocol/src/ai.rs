//! Wire types of the AI analysis of alerts: the provider the hub calls, an
//! OpenAI-compatible API, and the limits it keeps to (`/api/ai`). Only the
//! hub talks to the provider. It never sends the API key back.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::AlertSeverity;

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
