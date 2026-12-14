//! VPN state in Postgres: the hub's key and the peers.

use std::{collections::HashSet, net::Ipv4Addr};

use chrono::{DateTime, Utc};
use sqlx::PgPool;

use super::{keys, net::Ipv4Net};
use crate::secrets::{self, Column};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerKind {
    /// An agent host, enrolled with its token (`token create`).
    Server,
    /// An admin machine reaching the UI (`vpn peer add`).
    Device,
}

impl PeerKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Device => "device",
        }
    }
}

#[derive(sqlx::FromRow)]
pub struct Peer {
    pub name: String,
    pub kind: String,
    pub address: String,
    pub public_key: String,
    pub created_at: DateTime<Utc>,
}

impl Peer {
    pub fn ip(&self) -> Option<Ipv4Addr> {
        self.address.parse().ok()
    }

    pub fn is_server(&self) -> bool {
        self.kind == PeerKind::Server.as_str()
    }
}

/// The hub's private key, generated on first use (stored encrypted).
pub async fn hub_private_key(db: &PgPool) -> anyhow::Result<String> {
    let fresh = keys::generate()?;
    sqlx::query("INSERT INTO vpn_hub (id, private_key) VALUES (true, $1) ON CONFLICT DO NOTHING")
        .bind(secrets::seal_text(Column::VpnHubKey, &fresh.private))
        .execute(db)
        .await?;
    let stored: String = sqlx::query_scalar("SELECT private_key FROM vpn_hub WHERE id")
        .fetch_one(db)
        .await?;
    Ok(secrets::open_text(Column::VpnHubKey, &stored)?)
}

pub async fn peers(db: &PgPool) -> sqlx::Result<Vec<Peer>> {
    sqlx::query_as(
        "SELECT name, kind, address, public_key, created_at FROM vpn_peers ORDER BY name",
    )
    .fetch_all(db)
    .await
}

/// Gives `name` the public key `public_key` and returns its tunnel address.
/// A new peer gets the lowest free address of `subnet`; an existing one keeps
/// its address (re-keying), unless it is no longer inside `subnet`.
pub async fn enroll(
    db: &PgPool,
    subnet: Ipv4Net,
    name: &str,
    kind: PeerKind,
    public_key: &str,
) -> anyhow::Result<Ipv4Addr> {
    let mut tx = db.begin().await?;
    // Allocation reads every address, then inserts: serialize enrollments.
    sqlx::query("LOCK TABLE vpn_peers IN SHARE ROW EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await?;
    let existing: Option<(String, String)> =
        sqlx::query_as("SELECT kind, address FROM vpn_peers WHERE name = $1")
            .bind(name)
            .fetch_optional(&mut *tx)
            .await?;
    if let Some((existing_kind, _)) = &existing
        && existing_kind != kind.as_str()
    {
        anyhow::bail!("a VPN peer named {name} already exists as a {existing_kind}");
    }
    let kept = existing
        .as_ref()
        .and_then(|(_, a)| a.parse::<Ipv4Addr>().ok())
        .filter(|a| subnet.contains(*a) && *a != subnet.addr);
    let address = match kept {
        Some(address) => address,
        None => {
            let used: Vec<String> =
                sqlx::query_scalar("SELECT address FROM vpn_peers WHERE name <> $1")
                    .bind(name)
                    .fetch_all(&mut *tx)
                    .await?;
            let used: HashSet<Ipv4Addr> = used.iter().filter_map(|a| a.parse().ok()).collect();
            subnet
                .first_free(subnet.addr, &used)
                .ok_or_else(|| anyhow::anyhow!("no free address left in {subnet}"))?
        }
    };
    sqlx::query(
        "INSERT INTO vpn_peers (name, kind, address, public_key) VALUES ($1, $2, $3, $4)
         ON CONFLICT (name) DO UPDATE
         SET address = EXCLUDED.address, public_key = EXCLUDED.public_key, rotated_at = now()",
    )
    .bind(name)
    .bind(kind.as_str())
    .bind(address.to_string())
    .bind(public_key)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(address)
}

pub async fn exists(db: &PgPool, name: &str) -> sqlx::Result<bool> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM vpn_peers WHERE name = $1)")
        .bind(name)
        .fetch_one(db)
        .await
}

/// Removes the peer; `false` if there is no peer of that kind with that name.
pub async fn remove(db: &PgPool, name: &str, kind: PeerKind) -> sqlx::Result<bool> {
    let res = sqlx::query("DELETE FROM vpn_peers WHERE name = $1 AND kind = $2")
        .bind(name)
        .bind(kind.as_str())
        .execute(db)
        .await?;
    Ok(res.rows_affected() > 0)
}
