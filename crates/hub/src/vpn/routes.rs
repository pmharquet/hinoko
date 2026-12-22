//! The tunnel in the API: its status, its root certificate and its zones.

use axum::{
    Extension, Json, Router,
    extract::State,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use hinoko_protocol::{ActivityKind, TunnelZones, TunnelZonesUpdate, VpnStatus};

use crate::{
    accounts::auth::CurrentUser,
    activity::{self, Entry},
    http::error::ApiError,
    proxy,
    state::AppState,
    vpn::{
        Vpn,
        ca::{self, NoZones},
        zones::{self, Zones, ZonesError},
    },
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/vpn", get(vpn_status))
        .route("/vpn/ca.crt", get(vpn_root))
        .route("/vpn/zones", get(get_zones).put(set_zones))
}

async fn vpn_status(State(state): State<AppState>) -> Json<VpnStatus> {
    Json(Vpn::status(state.vpn.as_deref()))
}

/// The root certificate devices trust to open protected domains inside the
/// tunnel (see `vpn::ca`), to install: made on first use. None until the
/// tunnel has zones.
async fn vpn_root(State(state): State<AppState>) -> Result<Response, ApiError> {
    if state.vpn.is_none() {
        return Err(ApiError::not_found());
    }
    let root = ca::root(&state.db).await.map_err(|err| {
        if err.is::<NoZones>() {
            ApiError::not_found()
        } else {
            ApiError::internal(err)
        }
    })?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/x-x509-ca-cert"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"hinoko-tunnel.crt\"",
            ),
        ],
        root.certificate,
    )
        .into_response())
}

async fn get_zones(State(state): State<AppState>) -> Result<Json<TunnelZones>, ApiError> {
    if state.vpn.is_none() {
        return Err(ApiError::not_found());
    }
    tunnel_zones(&state).await.map(Json)
}

/// Replaces the tunnel's zones. Other zones make a new root, so every
/// server's proxy gets new certificates, and the names now outside are
/// closed inside the tunnel.
async fn set_zones(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<TunnelZonesUpdate>,
) -> Result<Json<TunnelZones>, ApiError> {
    let Some(vpn) = &state.vpn else {
        return Err(ApiError::not_found());
    };
    let zones = Zones::parse(&body.zones).map_err(|err| match err {
        ZonesError::Invalid(zone) => {
            ApiError::code(StatusCode::BAD_REQUEST, "invalid_tunnel_zone").with_detail(zone)
        }
        ZonesError::TooMany => ApiError::code(StatusCode::BAD_REQUEST, "too_many_tunnel_zones"),
    })?;
    if zones != zones::load(&state.db).await? {
        zones::save(&state.db, &zones).await?;
        vpn.routes.set_zones(zones.clone());
        let entry = Entry::new(ActivityKind::TunnelZonesChanged)
            .user(user.id)
            .detail_opt(
                "zones",
                (!zones.is_empty()).then(|| zones.as_slice().join(", ")),
            );
        activity::record(&state, entry).await;
        proxy::sync_all(&state).await?;
    }
    tunnel_zones(&state).await.map(Json)
}

/// The tunnel's zones, and when the root that vouches for them, made now if
/// needed, is replaced.
async fn tunnel_zones(state: &AppState) -> Result<TunnelZones, ApiError> {
    let zones = zones::load(&state.db).await?;
    let root_replaced_at = match ca::root(&state.db).await {
        Ok(root) => Some(root.replaced_at()),
        Err(err) if err.is::<NoZones>() => None,
        Err(err) => return Err(ApiError::internal(err)),
    };
    Ok(TunnelZones {
        zones: zones.as_slice().to_vec(),
        root_replaced_at,
    })
}
