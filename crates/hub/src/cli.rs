//! Command line of the hub binary. Without a subcommand it runs the server.

use clap::{Parser, Subcommand};
use sqlx::PgPool;

use crate::tokens;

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
}

#[derive(Subcommand)]
pub enum TokenCommand {
    /// Issue the token of a new server and print it once.
    Create { server_name: String },
    /// List tokens (the tokens themselves are never stored).
    List,
    /// Revoke a server's token; its agent is disconnected within seconds.
    Revoke { server_name: String },
    /// Replace a server's token with a new one, printed once.
    Rotate { server_name: String },
}

pub async fn run_token(db: &PgPool, command: TokenCommand) -> anyhow::Result<()> {
    match command {
        TokenCommand::Create { server_name } => {
            let name = valid_name(&server_name)?;
            let token = tokens::generate()?;
            if tokens::create(db, name, &tokens::hash(&token))
                .await?
                .is_none()
            {
                anyhow::bail!("{name} already has a token; use `token rotate {name}`");
            }
            print_token(name, &token);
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
                    .map_or_else(|| "never".into(), |d| d.format("%F %T UTC").to_string());
                println!(
                    "{:<24} {:<8} created {}  last used {}",
                    t.server_name,
                    status,
                    t.created_at.format("%F %T UTC"),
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
        }
        TokenCommand::Rotate { server_name } => {
            let name = valid_name(&server_name)?;
            let token = tokens::generate()?;
            if !tokens::rotate(db, name, &tokens::hash(&token)).await? {
                anyhow::bail!("{name} has no token; use `token create {name}`");
            }
            print_token(name, &token);
            println!("The previous token no longer works; update the agent with the new one.");
        }
    }
    Ok(())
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
            Some(Command::Token(TokenCommand::Create { server_name })) if server_name == "web-1"
        ));
        let cli = Cli::parse_from(["hinoko-hub", "token", "list"]);
        assert!(matches!(
            cli.command,
            Some(Command::Token(TokenCommand::List))
        ));
        assert!(Cli::try_parse_from(["hinoko-hub", "token", "revoke"]).is_err());
    }

    #[test]
    fn rejects_blank_names() {
        assert!(valid_name("  ").is_err());
        assert_eq!(valid_name(" web ").unwrap(), "web");
    }
}
