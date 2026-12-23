//! REST routes under `/api`.

use axum::{Router, middleware, routing::get};

use crate::{
    accounts::{auth, me, security, twofactor, users},
    activity, agents, ai,
    alerts::{self, notify},
    backups::{self, downloads},
    containers, domains, live, mcp, oidc,
    projects::{self, databases, deployments},
    protection::{attacks, bans, vulnerabilities},
    proxy::{self, gate},
    servers::{self, checklist, resources, usage},
    settings,
    state::AppState,
    terminal, vpn, workspaces,
};

/// Everything but `/auth/*`, `/gate/authorize` and `/agent` requires a session.
/// Every request but `GET` and `HEAD` must come from a page of the hub, or
/// from no web page at all (see [`auth::cross_origin_write`]).
///
/// Behind the session, every route is for administrators only
/// ([`auth::require_admin`]) but the signed-in account's own (`/me`,
/// `/me/2fa`, `/me/mcp-tokens`): a new route is closed to members unless
/// added to `own`.
pub fn router(state: AppState) -> Router<AppState> {
    let same_origin_writes =
        middleware::from_fn_with_state(state.clone(), auth::refuse_cross_origin_writes);
    let admin = Router::new()
        .route(
            "/live",
            get(live::connect).layer(middleware::from_fn_with_state(
                state.clone(),
                auth::require_same_origin,
            )),
        )
        .merge(vpn::routes::router())
        .merge(activity::router())
        .merge(ai::router())
        .merge(alerts::router())
        .merge(attacks::router())
        .merge(notify::router())
        .merge(security::router())
        .merge(bans::router())
        .merge(projects::router())
        .merge(deployments::router())
        .merge(backups::router())
        .merge(backups::hub::router())
        .merge(downloads::router())
        .merge(servers::router())
        .merge(checklist::router())
        .merge(vulnerabilities::router())
        .merge(resources::router())
        .merge(usage::router())
        .merge(containers::router(state.clone()))
        .merge(databases::router())
        .merge(domains::router())
        .merge(domains::history::router())
        .merge(proxy::router())
        .merge(gate::router())
        .merge(settings::router())
        .merge(twofactor::admin_router())
        .merge(users::router())
        .merge(oidc::api_router())
        .merge(mcp::admin_router())
        .merge(terminal::router(state.clone()))
        .merge(workspaces::router(state.clone()))
        .route_layer(middleware::from_fn(auth::require_admin));
    let own = Router::new()
        .merge(me::router())
        .merge(mcp::own_router())
        .merge(twofactor::router());
    let protected = admin
        .merge(own)
        .route_layer(middleware::from_fn_with_state(state, auth::require_session));
    Router::new()
        .merge(protected)
        .merge(auth::router())
        .merge(gate::public_router())
        .merge(twofactor::auth_router())
        .route("/agent", get(agents::connect))
        .route_layer(same_origin_writes)
}

#[cfg(test)]
mod tests;
