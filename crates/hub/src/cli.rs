//! Command line of the hub binary. Without a subcommand it runs the server.

use clap::{Parser, Subcommand};
use sqlx::PgPool;
use time::{format_description::BorrowedFormatItem, macros::format_description};

use crate::{
    agents::tokens,
    vpn::{self, store::PeerKind},
};

/// A day, then a time of day, as the commands print them.
const DATE: &[BorrowedFormatItem<'_>] = format_description!("[year]-[month]-[day]");
const DATE_TIME: &[BorrowedFormatItem<'_>] =
    format_description!("[year]-[month]-[day] [hour]:[minute]:[second] UTC");

#[derive(Parser)]
#[command(name = "hinoko-hub", version, about)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand)]
pub enum Command {
    /// Manage the agent tokens (one per server).
    #[command(subcommand)]
    Token(TokenCommand),
    /// Manage the VPN (only with HINOKO_VPN=true).
    #[command(subcommand)]
    Vpn(VpnCommand),
    /// Manage accounts when nobody can sign in.
    #[command(subcommand)]
    User(UserCommand),
}

#[derive(Subcommand)]
pub enum UserCommand {
    /// Turn off an account's two-factor authentication (lost authenticator and recovery codes).
    #[command(name = "reset-2fa")]
    Reset2fa { username: String },
}

#[derive(Subcommand)]
pub enum TokenCommand {
    /// Issue the token of a new server and print it once (with its VPN config in VPN mode).
    Create {
        server_name: String,
        /// In VPN mode, issue no VPN peer: the agent reaches the hub another way.
        #[arg(long)]
        no_vpn: bool,
    },
    /// List tokens (the tokens themselves are never stored).
    List,
    /// Revoke a server's token (and remove its VPN peer); its agent is disconnected within seconds.
    Revoke { server_name: String },
    /// Replace a server's token with a new one, printed once (with new VPN keys in VPN mode).
    Rotate {
        server_name: String,
        /// In VPN mode, issue no new VPN keys and remove the server's peer.
        #[arg(long)]
        no_vpn: bool,
    },
}

#[derive(Subcommand)]
pub enum VpnCommand {
    /// VPN peers that are not servers: admin machines reaching the UI.
    #[command(subcommand)]
    Peer(PeerCommand),
    /// Print the root certificate devices trust to open protected domains inside the tunnel.
    Ca,
}

#[derive(Subcommand)]
pub enum PeerCommand {
    /// Add a device and print its WireGuard config once.
    Add { name: String },
    /// Remove a device; its tunnel stops within seconds.
    Remove { name: String },
    /// List every peer, servers included.
    List,
}

pub async fn run_token(
    db: &PgPool,
    command: TokenCommand,
    vpn: Option<&vpn::Config>,
) -> anyhow::Result<()> {
    match command {
        TokenCommand::Create {
            server_name,
            no_vpn,
        } => {
            let name = valid_name(&server_name)?;
            let token = tokens::generate()?;
            if tokens::create(db, name, &tokens::hash(&token))
                .await?
                .is_none()
            {
                anyhow::bail!("{name} already has a token; use `token rotate {name}`");
            }
            print_token(name, &token);
            if let Some(vpn) = vpn.filter(|_| !no_vpn) {
                print_server_peer(db, vpn, name).await?;
            }
        }
        TokenCommand::List => {
            let all = tokens::list(db).await?;
            if all.is_empty() {
                println!("No tokens. Create one with `token create <server-name>`.");
            }
            for t in all {
                let status = if t.revoked_at.is_some() {
                    "revoked"
                } else {
                    "active"
                };
                let used = t
                    .last_used
                    .map_or_else(|| "never".into(), |d| d.format(DATE_TIME));
                println!(
                    "{:<24} {:<8} created {}  last used {}",
                    t.server_name,
                    status,
                    t.created_at.format(DATE_TIME),
                    used
                );
            }
        }
        TokenCommand::Revoke { server_name } => {
            let name = valid_name(&server_name)?;
            if !tokens::revoke(db, name).await? {
                anyhow::bail!("{name} has no active token");
            }
            println!("Token of {name} revoked; its agent will be disconnected within seconds.");
            // Whether VPN mode is on now or not: a revoked server keeps no tunnel.
            if vpn::store::remove(db, name, PeerKind::Server).await? {
                println!("Its VPN peer is removed too.");
            }
        }
        TokenCommand::Rotate {
            server_name,
            no_vpn,
        } => {
            let name = valid_name(&server_name)?;
            let token = tokens::generate()?;
            if !tokens::rotate(db, name, &tokens::hash(&token)).await? {
                anyhow::bail!("{name} has no token; use `token create {name}`");
            }
            print_token(name, &token);
            println!("The previous token no longer works; update the agent with the new one.");
            match vpn {
                Some(vpn) if !no_vpn => {
                    print_server_peer(db, vpn, name).await?;
                    println!(
                        "The previous VPN keys no longer work; replace the config on that server."
                    );
                }
                _ => {
                    if vpn::store::remove(db, name, PeerKind::Server).await? {
                        println!("Its VPN peer is removed.");
                    }
                }
            }
        }
    }
    Ok(())
}

pub async fn run_user(db: &PgPool, command: UserCommand) -> anyhow::Result<()> {
    let UserCommand::Reset2fa { username } = command;
    let username = username.trim();
    if username.is_empty() {
        anyhow::bail!("the username must not be empty");
    }
    match crate::accounts::twofactor::reset_by_username(db, username).await? {
        None => anyhow::bail!("no account named {username}"),
        Some(false) => println!("{username} has no two-factor authentication: nothing to reset."),
        Some(true) => println!(
            "Two-factor authentication of {username} is off; they can sign in with their password and set it up again."
        ),
    }
    Ok(())
}

pub async fn run_vpn(
    db: &PgPool,
    command: VpnCommand,
    vpn: Option<&vpn::Config>,
) -> anyhow::Result<()> {
    let command = match command {
        VpnCommand::Peer(command) => command,
        VpnCommand::Ca => {
            if vpn.is_none() {
                anyhow::bail!("VPN mode is off: set HINOKO_VPN=true (see docs/vpn.md)");
            }
            let root = match vpn::ca::root(db).await {
                Ok(root) => root,
                Err(err) if err.is::<vpn::ca::NoZones>() => anyhow::bail!(
                    "the tunnel has no zone yet. Add the domains you own under Network, Tunnel zones, in the web UI. See docs/vpn.md."
                ),
                Err(err) => return Err(err),
            };
            // Only the certificate goes to stdout:
            // `docker compose run --rm -T hub vpn ca > hinoko-tunnel.crt`.
            print!("{}", root.certificate);
            eprintln!(
                "It vouches for names under {}. The hub replaces it on {}.",
                root.zones.as_slice().join(", "),
                root.replaced_at().format(DATE)
            );
            eprintln!(
                "Install it on each device as a trusted root (see docs/vpn.md), to open protected domains inside the tunnel."
            );
            return Ok(());
        }
    };
    match command {
        PeerCommand::Add { name } => {
            let Some(vpn) = vpn else {
                anyhow::bail!("VPN mode is off: set HINOKO_VPN=true (see docs/vpn.md)");
            };
            let name = valid_name(&name)?;
            if vpn::store::exists(db, name).await? {
                anyhow::bail!("a VPN peer named {name} already exists");
            }
            let peer = vpn::issue_peer(db, vpn, name, PeerKind::Device).await?;
            // Only the config goes to stdout, so it can be redirected to a file:
            // `docker compose run --rm -T hub vpn peer add laptop > laptop.conf`.
            eprintln!(
                "WireGuard config for {name}, tunnel address {} (shown only once, it holds the private key):",
                peer.address
            );
            print!("{}", peer.conf);
            if vpn.endpoint.is_none() {
                eprintln!(
                    "HINOKO_VPN_ENDPOINT is not set: replace the Endpoint placeholder with the hub's public host and UDP port."
                );
            }
            eprintln!(
                "Import it in the WireGuard app of that device, then open http://{}:{}.",
                vpn.address.addr, vpn.http_port
            );
            if vpn.only {
                eprintln!(
                    "To open protected domains inside the tunnel, the device also trusts the root certificate of `vpn ca`."
                );
            }
        }
        PeerCommand::Remove { name } => {
            let name = valid_name(&name)?;
            if !vpn::store::remove(db, name, PeerKind::Device).await? {
                anyhow::bail!(
                    "no device peer named {name} (a server's peer goes away with `token revoke`)"
                );
            }
            println!("Peer {name} removed; its tunnel stops within seconds.");
        }
        PeerCommand::List => {
            let peers = vpn::store::peers(db).await?;
            if peers.is_empty() {
                println!("No VPN peers.");
            }
            for p in peers {
                println!(
                    "{:<24} {:<7} {:<15} created {}",
                    p.name,
                    p.kind,
                    p.address,
                    p.created_at.format(DATE_TIME)
                );
            }
        }
    }
    Ok(())
}

async fn print_server_peer(db: &PgPool, vpn: &vpn::Config, name: &str) -> anyhow::Result<()> {
    let peer = vpn::issue_peer(db, vpn, name, PeerKind::Server).await?;
    print_peer_conf(vpn, name, &peer);
    println!(
        "Then point its agent at the hub through the tunnel:\n  HINOKO_HUB_URL=ws://{}:{}/api/agent",
        vpn.address.addr, vpn.http_port
    );
    let ip = vpn.address.addr;
    let o = ip.octets();
    if !(ip.is_private() || (o[0] == 100 && (64..128).contains(&o[1]))) {
        println!(
            "The tunnel is on a public address range: add -e HINOKO_ALLOW_INSECURE_HUB=true to the agent, which refuses a clear-text ws:// address otherwise (WireGuard encrypts the traffic)."
        );
    }
    Ok(())
}

fn print_peer_conf(vpn: &vpn::Config, name: &str, peer: &vpn::IssuedPeer) {
    println!(
        "\nWireGuard config for {name}, tunnel address {} (shown only once, it holds the private key):\n",
        peer.address
    );
    println!("{}", peer.conf);
    if vpn.endpoint.is_none() {
        println!(
            "HINOKO_VPN_ENDPOINT is not set: replace the Endpoint placeholder with the hub's public host and UDP port."
        );
    }
    println!(
        "On a Linux host: save it as /etc/wireguard/hinoko.conf, then `systemctl enable --now wg-quick@hinoko`."
    );
}

fn valid_name(name: &str) -> anyhow::Result<&str> {
    let name = name.trim();
    if name.is_empty() {
        anyhow::bail!("the server name must not be empty");
    }
    Ok(name)
}

fn print_token(name: &str, token: &str) {
    println!("Token for {name} (shown only once, store it now):\n\n{token}\n");
    println!("Set it as HINOKO_AGENT_TOKEN on that server's agent.");
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[test]
    fn no_subcommand_runs_the_server() {
        assert!(Cli::parse_from(["hinoko-hub"]).command.is_none());
    }

    #[test]
    fn parses_token_commands() {
        let cli = Cli::parse_from(["hinoko-hub", "token", "create", "web-1"]);
        assert!(matches!(
            cli.command,
            Some(Command::Token(TokenCommand::Create { server_name, no_vpn: false })) if server_name == "web-1"
        ));
        let cli = Cli::parse_from(["hinoko-hub", "token", "rotate", "local", "--no-vpn"]);
        assert!(matches!(
            cli.command,
            Some(Command::Token(TokenCommand::Rotate { no_vpn: true, .. }))
        ));
        let cli = Cli::parse_from(["hinoko-hub", "token", "list"]);
        assert!(matches!(
            cli.command,
            Some(Command::Token(TokenCommand::List))
        ));
        assert!(Cli::try_parse_from(["hinoko-hub", "token", "revoke"]).is_err());
    }

    #[test]
    fn parses_the_two_factor_reset() {
        let cli = Cli::parse_from(["hinoko-hub", "user", "reset-2fa", "alice"]);
        assert!(matches!(
            cli.command,
            Some(Command::User(UserCommand::Reset2fa { username })) if username == "alice"
        ));
        assert!(Cli::try_parse_from(["hinoko-hub", "user", "reset-2fa"]).is_err());
    }

    #[test]
    fn parses_vpn_peer_commands() {
        let cli = Cli::parse_from(["hinoko-hub", "vpn", "peer", "add", "laptop"]);
        assert!(matches!(
            cli.command,
            Some(Command::Vpn(VpnCommand::Peer(PeerCommand::Add { name }))) if name == "laptop"
        ));
        let cli = Cli::parse_from(["hinoko-hub", "vpn", "peer", "list"]);
        assert!(matches!(
            cli.command,
            Some(Command::Vpn(VpnCommand::Peer(PeerCommand::List)))
        ));
        assert!(Cli::try_parse_from(["hinoko-hub", "vpn", "peer", "remove"]).is_err());
        let cli = Cli::parse_from(["hinoko-hub", "vpn", "ca"]);
        assert!(matches!(cli.command, Some(Command::Vpn(VpnCommand::Ca))));
    }

    #[test]
    fn rejects_blank_names() {
        assert!(valid_name("  ").is_err());
        assert_eq!(valid_name(" web ").unwrap(), "web");
    }
}
