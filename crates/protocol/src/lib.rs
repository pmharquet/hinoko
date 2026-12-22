//! Wire types shared by the hub, the agents and the web client.
//!
//! TypeScript bindings are generated into `web/src/api/types` by
//! `cargo test -p hinoko-protocol`.

use serde::{Deserialize, Serialize};
use ts_rs::TS;
use uuid::Uuid;

pub mod ai;
pub mod attacks;
pub mod bans;
pub mod databases;
pub mod paths;
pub mod refs;
pub mod resources;
pub mod security;
mod timestamp;
pub mod two_factor;
pub mod usage;
pub mod vulnerabilities;
pub mod workspaces;

pub use ai::*;
pub use attacks::*;
pub use bans::*;
pub use databases::*;
pub use resources::*;
pub use security::*;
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
