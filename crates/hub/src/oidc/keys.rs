//! The RS256 keys ID tokens are signed with.
//!
//! The hub generates them (the `rsa` crate) and keeps them in Postgres,
//! encrypted (see `secrets`); `ring` signs and verifies. One key signs at a
//! time; it is replaced after [`ROTATE_AFTER`], and a replaced key stays in
//! the JWKS for [`KEEP_RETIRED`] so that what it signed still verifies.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hinoko_protocol::Timestamp;
use ring::{
    rand::SystemRandom,
    rsa::PublicKeyComponents,
    signature::{self, RsaKeyPair},
};
use rsa::pkcs1::EncodeRsaPrivateKey;
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::secrets::{self, Column};

/// How long a key signs before it is replaced.
pub const ROTATE_AFTER: time::Duration = time::Duration::days(30);
/// How long a replaced key stays published.
pub const KEEP_RETIRED: time::Duration = time::Duration::days(7);
const KEY_BITS: usize = 2048;

/// The key that signs, ready to use.
pub struct SigningKey {
    pub kid: String,
    pair: RsaKeyPair,
}

impl SigningKey {
    /// A JWT (JWS compact serialization) of `claims`, signed with RS256.
    pub fn sign(&self, claims: &Value) -> anyhow::Result<String> {
        self.sign_typed("JWT", claims)
    }

    /// Like [`sign`](Self::sign), with another `typ` header, such as `logout+jwt`.
    pub fn sign_typed(&self, typ: &str, claims: &Value) -> anyhow::Result<String> {
        let header = json!({ "alg": "RS256", "typ": typ, "kid": self.kid });
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims)?)
        );
        let mut signature = vec![0; self.pair.public().modulus_len()];
        self.pair
            .sign(
                &signature::RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                input.as_bytes(),
                &mut signature,
            )
            .map_err(|_| anyhow::anyhow!("RSA signing failed"))?;
        Ok(format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature)))
    }
}

/// A new key: its id, PKCS#1 DER private key, and base64url `n` and `e`.
/// Slow (prime generation): call it off the async workers.
fn generate() -> anyhow::Result<(String, Vec<u8>, String, String)> {
    let key = rsa::PrivateKey::new(&mut getrandom::SysRng, KEY_BITS)?;
    let der = key.to_pkcs1_der()?.as_bytes().to_vec();
    let pair = RsaKeyPair::from_der(&der).map_err(|err| anyhow::anyhow!("{err}"))?;
    let public = PublicKeyComponents::<Vec<u8>>::from(pair.public());
    let mut id = [0u8; 12];
    getrandom::fill(&mut id).map_err(|err| anyhow::anyhow!("no randomness available: {err}"))?;
    Ok((
        URL_SAFE_NO_PAD.encode(id),
        der,
        URL_SAFE_NO_PAD.encode(public.n),
        URL_SAFE_NO_PAD.encode(public.e),
    ))
}

/// The key that signs now, created when there is none yet.
pub async fn signing_key(db: &PgPool) -> anyhow::Result<SigningKey> {
    let active = || async {
        sqlx::query_as::<_, (String, Vec<u8>)>(
            "SELECT kid, private_der FROM oidc_keys WHERE retired_at IS NULL",
        )
        .fetch_optional(db)
        .await
    };
    let (kid, der) = match active().await? {
        Some(key) => key,
        None => {
            rotate(db, false).await?;
            active()
                .await?
                .ok_or_else(|| anyhow::anyhow!("no signing key after creating one"))?
        }
    };
    let der = secrets::open(Column::OidcSigningKey, &der)?;
    let pair = RsaKeyPair::from_der(&der).map_err(|err| anyhow::anyhow!("{err}"))?;
    Ok(SigningKey { kid, pair })
}

/// Creates a key when there is none, or when the one signing is due for
/// replacement (or always, with `force`), and drops the keys retired long
/// enough ago. Returns whether a key was created.
pub async fn rotate(db: &PgPool, force: bool) -> anyhow::Result<bool> {
    let mut tx = db.begin().await?;
    // One hub at a time: the others see the new key once this one commits.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('hinoko-oidc-keys'))")
        .execute(&mut *tx)
        .await?;
    let due: bool = sqlx::query_scalar(
        "SELECT NOT EXISTS (SELECT 1 FROM oidc_keys \
         WHERE retired_at IS NULL AND created_at > $1)",
    )
    .bind(Timestamp::now() - ROTATE_AFTER)
    .fetch_one(&mut *tx)
    .await?;
    let created = due || force;
    if created {
        let (kid, der, n, e) = tokio::task::spawn_blocking(generate).await??;
        sqlx::query("UPDATE oidc_keys SET retired_at = now() WHERE retired_at IS NULL")
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO oidc_keys (kid, private_der, n, e) VALUES ($1, $2, $3, $4)")
            .bind(&kid)
            .bind(secrets::seal(Column::OidcSigningKey, &der))
            .bind(n)
            .bind(e)
            .execute(&mut *tx)
            .await?;
        tracing::info!(%kid, "new ID token signing key");
    }
    sqlx::query("DELETE FROM oidc_keys WHERE retired_at <= $1")
        .bind(Timestamp::now() - KEEP_RETIRED)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(created)
}

/// The published keys (`n` and `e` by key id), the signing one first.
async fn published(db: &PgPool) -> sqlx::Result<Vec<(String, String, String)>> {
    sqlx::query_as(
        "SELECT kid, n, e FROM oidc_keys \
         WHERE retired_at IS NULL OR retired_at > $1 \
         ORDER BY retired_at DESC NULLS FIRST",
    )
    .bind(Timestamp::now() - KEEP_RETIRED)
    .fetch_all(db)
    .await
}

/// The JSON Web Key Set apps verify ID tokens with.
pub async fn jwks(db: &PgPool) -> anyhow::Result<Value> {
    if published(db).await?.is_empty() {
        signing_key(db).await?;
    }
    let keys: Vec<Value> = published(db)
        .await?
        .into_iter()
        .map(|(kid, n, e)| json!({ "kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid, "n": n, "e": e }))
        .collect();
    Ok(json!({ "keys": keys }))
}

/// The claims of a JWT this hub signed with a published key, whatever its
/// expiry; `None` when it is not one.
pub async fn verify(db: &PgPool, token: &str) -> anyhow::Result<Option<Value>> {
    let mut parts = token.split('.');
    let (Some(header), Some(claims), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Ok(None);
    };
    let decode = |part: &str| URL_SAFE_NO_PAD.decode(part).ok();
    let Some(header) = decode(header).and_then(|h| serde_json::from_slice::<Value>(&h).ok()) else {
        return Ok(None);
    };
    if header["alg"] != "RS256" {
        return Ok(None);
    }
    let Some(kid) = header["kid"].as_str() else {
        return Ok(None);
    };
    let Some((_, n, e)) = published(db).await?.into_iter().find(|(k, _, _)| k == kid) else {
        return Ok(None);
    };
    let (Some(n), Some(e), Some(sig)) = (decode(&n), decode(&e), decode(sig)) else {
        return Ok(None);
    };
    // What was signed: the header and the claims, as sent.
    let input = &token[..token.rfind('.').unwrap_or_default()];
    let key = PublicKeyComponents { n, e };
    if key
        .verify(
            &signature::RSA_PKCS1_2048_8192_SHA256,
            input.as_bytes(),
            &sig,
        )
        .is_err()
    {
        return Ok(None);
    }
    Ok(decode(claims).and_then(|c| serde_json::from_slice(&c).ok()))
}
