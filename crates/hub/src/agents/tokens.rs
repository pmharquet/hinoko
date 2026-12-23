//! Per-server agent tokens: generation, hashing and storage.
//!
//! A token is 32 random bytes, so a plain SHA-256 is enough to store it:
//! there is nothing to brute-force. The plain token is shown once, at
//! creation or rotation, and never stored.

use hinoko_protocol::Timestamp;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use crate::accounts::revocations::Standing;

const PREFIX: &str = "hk_";
const RANDOM_BYTES: usize = 32;

/// Generates a new token such as `hk_` followed by 64 hex characters.
pub fn generate() -> anyhow::Result<String> {
    let mut bytes = [0u8; RANDOM_BYTES];
    getrandom::fill(&mut bytes).map_err(|err| anyhow::anyhow!("no randomness available: {err}"))?;
    let mut token = String::from(PREFIX);
    for b in bytes {
        token.push_str(&format!("{b:02x}"));
    }
    Ok(token)
}

/// Whether `token` has the shape of a token issued by [`generate`].
pub fn is_well_formed(token: &str) -> bool {
    token.strip_prefix(PREFIX).is_some_and(|hex| {
        hex.len() == RANDOM_BYTES * 2 && hex.bytes().all(|b| b.is_ascii_hexdigit())
    })
}

pub fn hash(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

/// The token an agent presents, from an `Authorization` header value.
pub fn from_bearer(header: &str) -> Option<&str> {
    header.strip_prefix("Bearer ").filter(|t| is_well_formed(t))
}

/// An active token, as seen when an agent connects.
#[derive(Clone)]
pub struct Grant {
    pub id: Uuid,
    pub server_name: String,
    hash: Vec<u8>,
}

/// Looks up the active (not revoked) token matching `token`.
pub async fn authenticate(db: &PgPool, token: &str) -> sqlx::Result<Option<Grant>> {
    let hash = hash(token);
    let row: Option<(Uuid, String)> = sqlx::query_as(
        "UPDATE server_tokens SET last_used = now()
         WHERE token_hash = $1 AND revoked_at IS NULL
         RETURNING id, server_name",
    )
    .bind(&hash)
    .fetch_optional(db)
    .await?;
    Ok(row.map(|(id, server_name)| Grant {
        id,
        server_name,
        hash,
    }))
}

/// Whether the grant is still valid: not revoked, not rotated.
pub async fn standing(db: &PgPool, grant: &Grant) -> sqlx::Result<Standing> {
    let valid: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM server_tokens
                        WHERE id = $1 AND token_hash = $2 AND revoked_at IS NULL)",
    )
    .bind(grant.id)
    .bind(&grant.hash)
    .fetch_one(db)
    .await?;
    Ok(if valid {
        Standing::Holds { until: None }
    } else {
        Standing::Ended
    })
}

/// Stores a new token for `server_name`; `None` if the server already has one.
pub async fn create(
    db: impl sqlx::PgExecutor<'_>,
    server_name: &str,
    hash: &[u8],
) -> sqlx::Result<Option<Uuid>> {
    sqlx::query_scalar(
        "INSERT INTO server_tokens (id, server_name, token_hash) VALUES ($1, $2, $3)
         ON CONFLICT (server_name) DO NOTHING RETURNING id",
    )
    .bind(Uuid::new_v4())
    .bind(server_name)
    .bind(hash)
    .fetch_optional(db)
    .await
}

/// Revokes the server's token; `false` if there is no active one.
pub async fn revoke(db: &PgPool, server_name: &str) -> sqlx::Result<bool> {
    let res = sqlx::query(
        "UPDATE server_tokens SET revoked_at = now()
         WHERE server_name = $1 AND revoked_at IS NULL",
    )
    .bind(server_name)
    .execute(db)
    .await?;
    Ok(res.rows_affected() > 0)
}

/// Replaces the server's token (also un-revokes it); `false` if it has none.
pub async fn rotate(db: &PgPool, server_name: &str, hash: &[u8]) -> sqlx::Result<bool> {
    let res = sqlx::query(
        "UPDATE server_tokens
         SET token_hash = $2, rotated_at = now(), revoked_at = NULL, last_used = NULL
         WHERE server_name = $1",
    )
    .bind(server_name)
    .bind(hash)
    .execute(db)
    .await?;
    Ok(res.rows_affected() > 0)
}

#[derive(sqlx::FromRow)]
pub struct TokenInfo {
    pub server_name: String,
    pub created_at: Timestamp,
    pub revoked_at: Option<Timestamp>,
    pub last_used: Option<Timestamp>,
}

pub async fn list(db: &PgPool) -> sqlx::Result<Vec<TokenInfo>> {
    sqlx::query_as(
        "SELECT server_name, created_at, revoked_at, last_used
         FROM server_tokens ORDER BY server_name",
    )
    .fetch_all(db)
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_tokens_are_well_formed_and_unique() {
        let a = generate().unwrap();
        let b = generate().unwrap();
        assert!(is_well_formed(&a));
        assert_eq!(a.len(), 3 + 64);
        assert_ne!(a, b);
    }

    #[test]
    fn rejects_malformed_tokens() {
        assert!(!is_well_formed(""));
        assert!(!is_well_formed("hk_abc"));
        assert!(!is_well_formed(&format!("xx_{}", "a".repeat(64))));
        assert!(!is_well_formed(&format!("hk_{}", "g".repeat(64))));
    }

    #[test]
    fn hash_is_stable_and_distinct() {
        let t = generate().unwrap();
        assert_eq!(hash(&t), hash(&t));
        assert_eq!(hash(&t).len(), 32);
        assert_ne!(hash(&t), hash(&generate().unwrap()));
        assert_ne!(hash(&t), t.as_bytes());
    }

    #[test]
    fn parses_bearer_header() {
        let t = generate().unwrap();
        assert_eq!(from_bearer(&format!("Bearer {t}")), Some(t.as_str()));
        assert_eq!(from_bearer(&t), None);
        assert_eq!(from_bearer("Bearer nope"), None);
    }
}
