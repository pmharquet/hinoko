//! Wire types of a server's network: its interfaces and listening ports.

use serde::{Deserialize, Serialize};
use ts_rs::TS;
use uuid::Uuid;

use crate::Timestamp;

/// A server's network, as its agent sees the host.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct NetworkFacts {
    pub interfaces: Vec<NetInterface>,
    /// Listening TCP sockets and bound UDP sockets, by protocol then port.
    pub listening: Vec<ListeningPort>,
}

/// A network interface of the host and its addresses (loopback and link-local left out).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct NetInterface {
    pub name: String,
    pub addresses: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum TransportProtocol {
    Tcp,
    Udp,
}

/// A socket the host listens on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ListeningPort {
    pub protocol: TransportProtocol,
    /// The address it is bound to (`0.0.0.0`, `::`, `127.0.0.1`...).
    pub address: String,
    pub port: u16,
    /// The program holding the socket, when it could be found.
    pub process: Option<String>,
    pub pid: Option<u32>,
}

/// What the hub knows about a server's network.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub struct ServerNetwork {
    pub server_id: Uuid,
    /// When the agent reported it.
    pub updated_at: Timestamp,
    pub facts: NetworkFacts,
}
