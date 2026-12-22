//! Wire types of the terminals.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Output messages of a terminal the agent sends ahead of the hub's
/// `TerminalAck`s: once that many wait, it stops reading the shell's output,
/// so a flood or a slow browser holds the shell back instead of filling memory.
pub const TERMINAL_WINDOW: usize = 16;

/// Text messages the web client sends on a terminal's WebSocket
/// (`/api/servers/{id}/terminal`); keystrokes go as binary messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "type", rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum TerminalCommand {
    /// The terminal now shows `cols` × `rows` characters.
    Resize { cols: u16, rows: u16 },
    /// One more output message was written to the screen: the shell may send
    /// another (see [`TERMINAL_WINDOW`]).
    Ack,
}

/// Text messages the hub sends on a terminal's WebSocket; the shell's output
/// comes as binary messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "type", rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum TerminalEvent {
    /// The terminal is over; the hub closes the WebSocket next.
    Ended {
        reason: TerminalEnd,
        /// With `Exited`: the shell's exit code, none when it was killed.
        exit_code: Option<i32>,
        /// With `Failed`: what went wrong, in the agent's words.
        detail: Option<String>,
    },
}

/// Why a terminal ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../../web/src/api/types/")]
pub enum TerminalEnd {
    /// The shell exited.
    Exited,
    /// The server is offline, or went offline meanwhile.
    ServerOffline,
    /// The server already has as many terminals open as the hub allows.
    TooMany,
    /// The shell could not start, or the agent did not answer.
    Failed,
    /// The session was signed out or revoked.
    SignedOut,
    /// A shell in a container was asked of an agent too old to open one.
    AgentOutdated,
    /// The server's agent refuses terminals (`AgentHello::terminal`).
    Disabled,
}
