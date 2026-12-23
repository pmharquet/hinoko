//! Wire types shared by the hub, the agents and the web client.
//!
//! TypeScript bindings are generated into `web/src/api/types` by
//! `cargo test -p hinoko-protocol`.

use serde::Deserialize;

mod accounts;
mod activity;
pub mod ai;
mod alerts;
mod apps;
pub mod attacks;
mod backups;
pub mod bans;
mod containers;
pub mod databases;
mod domains;
mod gate;
mod live;
mod messages;
mod network;
pub mod paths;
mod projects;
mod proxy;
pub mod refs;
pub mod resources;
pub mod security;
mod servers;
mod settings;
mod terminal;
mod timestamp;
pub mod two_factor;
pub mod usage;
pub mod vulnerabilities;
pub mod workspaces;

pub use accounts::*;
pub use activity::*;
pub use ai::*;
pub use alerts::*;
pub use apps::*;
pub use attacks::*;
pub use backups::*;
pub use bans::*;
pub use containers::*;
pub use databases::*;
pub use domains::*;
pub use gate::*;
pub use live::*;
pub use messages::*;
pub use network::*;
pub use projects::*;
pub use proxy::*;
pub use resources::*;
pub use security::*;
pub use servers::*;
pub use settings::*;
pub use terminal::*;
pub use timestamp::*;
pub use two_factor::*;
pub use usage::*;
pub use vulnerabilities::*;
pub use workspaces::*;

/// The default of the settings that are on unless a message says otherwise.
fn enabled() -> bool {
    true
}

/// Tells a field sent as `null` (`Some(None)`) from a missing one (`None`).
fn present<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

#[cfg(test)]
mod tests;
