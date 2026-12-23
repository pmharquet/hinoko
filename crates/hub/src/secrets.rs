//! The hub's secrets in Postgres are encrypted (AES-256-GCM) with a key kept
//! outside the database: its WireGuard private key, the tunnel's authority
//! and certificate keys, the keys that sign ID tokens, the TOTP secrets, the
//! passwords of projects' databases, the credentials of other services
//! (notification channels, the AI provider) and those of AI workspaces (API
//! keys, subscription tokens, push credentials).
//! A database dump alone gives none of them away.
//!
//! The key is `HINOKO_SECRET_KEY` when set, else the file
//! `HINOKO_SECRET_KEY_FILE`, made on first start. The database keeps a value
//! encrypted with it (`secret_key_check`): a hub given another key, or none,
//! refuses to start rather than write secrets nobody could read back. At each
//! start, values an older hub stored in clear are encrypted.

use std::{
    fmt,
    io::Write,
    path::{Path, PathBuf},
    sync::OnceLock,
};

use anyhow::{Context, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use sqlx::{PgConnection, PgPool};

pub const KEY_VAR: &str = "HINOKO_SECRET_KEY";
pub const KEY_FILE_VAR: &str = "HINOKO_SECRET_KEY_FILE";

const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;
/// Every encrypted value starts with it: the format's version, and what tells
/// it from a value stored in clear.
const PREFIX: &str = "enc:v1:";
/// What `secret_key_check` holds, encrypted.
const CHECK: &[u8] = b"hinoko secret key check";
/// Where the docs tell what to do about the key.
const DOCS: &str = "see docs/production.md, \"Back up and restore\"";

/// What an encrypted value is. Its name is bound to the ciphertext (as
/// associated data), so a value cannot be moved to another column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Column {
    /// `vpn_hub.private_key`: the hub's WireGuard key, base64.
    VpnHubKey,
    /// `tunnel_ca.key_der`: the tunnel authority's key, PKCS#8.
    TunnelCaKey,
    /// `tunnel_certificates.key`: a tunnel certificate's key, PEM.
    TunnelCertificateKey,
    /// `oidc_keys.private_der`: an ID token signing key, PKCS#1.
    OidcSigningKey,
    /// `user_totp.secret`: an account's TOTP secret.
    TotpSecret,
    /// `notification_channels.url`: where a channel sends, with its secret.
    ChannelUrl,
    /// `notification_channels.token`: a Telegram bot's or ntfy access token.
    ChannelToken,
    /// `database_logins.password`: a password to a project's database server.
    DatabasePassword,
    /// `ai_settings.api_key`: the key of the AI analysis' provider.
    AiApiKey,
    /// `ai_workspace_keys.value`: an API key of an AI workspace.
    WorkspaceKey,
    /// `ai_tokens.value`: a subscription token of an account's AI agents.
    AiToken,
    /// `project_push_credentials.secret`: what a project's AI workspaces push with.
    PushCredential,
    /// `secret_key_check.sealed`.
    Check,
}

impl Column {
    fn name(self) -> &'static str {
        match self {
            Self::VpnHubKey => "vpn_hub.private_key",
            Self::TunnelCaKey => "tunnel_ca.key_der",
            Self::TunnelCertificateKey => "tunnel_certificates.key",
            Self::OidcSigningKey => "oidc_keys.private_der",
            Self::TotpSecret => "user_totp.secret",
            Self::ChannelUrl => "notification_channels.url",
            Self::ChannelToken => "notification_channels.token",
            Self::DatabasePassword => "database_logins.password",
            Self::AiApiKey => "ai_settings.api_key",
            Self::WorkspaceKey => "ai_workspace_keys.value",
            Self::AiToken => "ai_tokens.value",
            Self::PushCredential => "project_push_credentials.secret",
            Self::Check => "secret_key_check.sealed",
        }
    }
}

/// A value the key does not open: another key's, altered, or in clear.
#[derive(Debug)]
pub struct Unreadable(Column);

impl fmt::Display for Unreadable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "a value of {} cannot be decrypted with the hub's secret key",
            self.0.name()
        )
    }
}

impl std::error::Error for Unreadable {}

impl From<Unreadable> for sqlx::Error {
    fn from(err: Unreadable) -> Self {
        Self::Decode(Box::new(err))
    }
}

/// The key the secrets are encrypted with.
pub struct SecretKey(LessSafeKey);

impl SecretKey {
    fn from_bytes(bytes: &[u8]) -> anyhow::Result<Self> {
        if bytes.len() != KEY_LEN {
            bail!("the key must be {KEY_LEN} bytes, got {}", bytes.len());
        }
        let key = UnboundKey::new(&AES_256_GCM, bytes)
            .map_err(|_| anyhow::anyhow!("AES-256-GCM refused the key"))?;
        Ok(Self(LessSafeKey::new(key)))
    }

    /// The key written as `HINOKO_SECRET_KEY` and the key file hold it: base64.
    fn parse(text: &str) -> anyhow::Result<Self> {
        let bytes = STANDARD.decode(text.trim()).map_err(|_| {
            anyhow::anyhow!(
                "the key must be {KEY_LEN} random bytes in base64, such as the output of \
                 `openssl rand -base64 {KEY_LEN}`"
            )
        })?;
        Self::from_bytes(&bytes)
    }

    /// A new random key, and its text.
    fn generate() -> anyhow::Result<(Self, String)> {
        let mut bytes = [0u8; KEY_LEN];
        getrandom::fill(&mut bytes)
            .map_err(|err| anyhow::anyhow!("no randomness available: {err}"))?;
        Ok((Self::from_bytes(&bytes)?, STANDARD.encode(bytes)))
    }

    /// `plain` encrypted for `column`: the prefix, a random nonce, then the
    /// ciphertext and its tag.
    pub fn seal(&self, column: Column, plain: &[u8]) -> Vec<u8> {
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).expect("no randomness available");
        let mut sealed = Vec::with_capacity(PREFIX.len() + NONCE_LEN + plain.len() + TAG_LEN);
        sealed.extend_from_slice(PREFIX.as_bytes());
        sealed.extend_from_slice(&nonce);
        let mut body = plain.to_vec();
        self.0
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(column.name().as_bytes()),
                &mut body,
            )
            .expect("AES-256-GCM sealing failed");
        sealed.append(&mut body);
        sealed
    }

    /// What [`seal`](Self::seal) encrypted for `column`.
    pub fn open(&self, column: Column, sealed: &[u8]) -> Result<Vec<u8>, Unreadable> {
        if !is_sealed(sealed) {
            return Err(Unreadable(column));
        }
        let (nonce, body) = sealed[PREFIX.len()..].split_at(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| Unreadable(column))?;
        let mut body = body.to_vec();
        let plain = self
            .0
            .open_in_place(nonce, Aad::from(column.name().as_bytes()), &mut body)
            .map_err(|_| Unreadable(column))?;
        Ok(plain.to_vec())
    }

    /// For a text column: the prefix, then the rest of [`seal`](Self::seal) in base64.
    pub fn seal_text(&self, column: Column, plain: &str) -> String {
        let sealed = self.seal(column, plain.as_bytes());
        format!("{PREFIX}{}", STANDARD.encode(&sealed[PREFIX.len()..]))
    }

    pub fn open_text(&self, column: Column, sealed: &str) -> Result<String, Unreadable> {
        let body = sealed
            .strip_prefix(PREFIX)
            .and_then(|body| STANDARD.decode(body).ok())
            .ok_or(Unreadable(column))?;
        let mut bytes = PREFIX.as_bytes().to_vec();
        bytes.extend_from_slice(&body);
        let plain = self.open(column, &bytes)?;
        String::from_utf8(plain).map_err(|_| Unreadable(column))
    }
}

/// Whether `value` is encrypted rather than stored in clear. Too short a
/// value is not, whatever it starts with: a 20-byte TOTP secret written in
/// clear by an older hub may start like one, never be as long.
fn is_sealed(value: &[u8]) -> bool {
    value.starts_with(PREFIX.as_bytes()) && value.len() >= PREFIX.len() + NONCE_LEN + TAG_LEN
}

fn is_sealed_text(value: &str) -> bool {
    value.starts_with(PREFIX)
}

static KEY: OnceLock<SecretKey> = OnceLock::new();

/// The hub's key, loaded by [`init`] before anything reads or writes a secret.
fn key() -> &'static SecretKey {
    #[cfg(test)]
    {
        KEY.get_or_init(|| SecretKey::parse(&tests::test_key_text()).expect("test key"))
    }
    #[cfg(not(test))]
    {
        KEY.get()
            .expect("the secret key is loaded at startup, before any secret is used")
    }
}

/// `plain` encrypted with the hub's key, for a binary column.
pub fn seal(column: Column, plain: &[u8]) -> Vec<u8> {
    key().seal(column, plain)
}

pub fn open(column: Column, sealed: &[u8]) -> Result<Vec<u8>, Unreadable> {
    key().open(column, sealed)
}

/// `plain` encrypted with the hub's key, for a text column.
pub fn seal_text(column: Column, plain: &str) -> String {
    key().seal_text(column, plain)
}

pub fn open_text(column: Column, sealed: &str) -> Result<String, Unreadable> {
    key().open_text(column, sealed)
}

/// Where the key comes from.
pub struct KeySource {
    /// `HINOKO_SECRET_KEY`: the key itself. It wins over the file.
    value: Option<String>,
    /// `HINOKO_SECRET_KEY_FILE`: the file that keeps it, made when missing.
    file: Option<PathBuf>,
}

impl KeySource {
    pub fn from_env() -> Self {
        Self {
            value: std::env::var(KEY_VAR).ok().filter(|v| !v.trim().is_empty()),
            file: std::env::var_os(KEY_FILE_VAR)
                .filter(|f| !f.is_empty())
                .map(PathBuf::from),
        }
    }

    /// Where the key was read from, for messages.
    fn describe(&self) -> String {
        match (&self.value, &self.file) {
            (Some(_), _) => KEY_VAR.to_owned(),
            (None, Some(file)) => format!("the key file {} ({KEY_FILE_VAR})", file.display()),
            (None, None) => "no key".to_owned(),
        }
    }

    /// The key, or `None` when nothing is set or its file does not exist yet.
    fn load(&self) -> anyhow::Result<Option<SecretKey>> {
        if let Some(value) = &self.value {
            let key =
                SecretKey::parse(value).with_context(|| format!("{KEY_VAR} is not a valid key"))?;
            if let Some(file) = self.stray_file() {
                tracing::warn!(
                    file = %file.display(),
                    "the key file holds another key than {KEY_VAR}, which the hub uses: keep a \
                     copy of {KEY_VAR}, as the file does not decrypt the database"
                );
            }
            return Ok(Some(key));
        }
        let Some(file) = &self.file else {
            return Ok(None);
        };
        match std::fs::read_to_string(file) {
            Ok(text) => SecretKey::parse(&text)
                .with_context(|| {
                    format!(
                        "the key file {} ({KEY_FILE_VAR}) does not hold a valid key",
                        file.display()
                    )
                })
                .map(Some),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err).with_context(|| {
                format!(
                    "cannot read the key file {} ({KEY_FILE_VAR})",
                    file.display()
                )
            }),
        }
    }

    /// The key file, when `HINOKO_SECRET_KEY` is set and the file holds
    /// another key: one a hub made before the variable was set, which a backup
    /// of the file would wrongly save.
    fn stray_file(&self) -> Option<&Path> {
        let (Some(value), Some(file)) = (&self.value, &self.file) else {
            return None;
        };
        let text = std::fs::read_to_string(file).ok()?;
        let bytes = |text: &str| STANDARD.decode(text.trim()).ok();
        (bytes(&text) != bytes(value)).then_some(file.as_path())
    }

    /// A new key, written to the key file.
    fn create(&self) -> anyhow::Result<SecretKey> {
        let Some(file) = &self.file else {
            bail!(
                "no key to encrypt the hub's secrets with: set {KEY_FILE_VAR} to a file in a \
                 volume of the hub (docker-compose.yml sets it), where the hub makes the key on \
                 first start, or {KEY_VAR} to a key ({DOCS})"
            );
        };
        let (key, text) = SecretKey::generate()?;
        write_key_file(file, &text).with_context(|| {
            format!(
                "cannot write the key file {} ({KEY_FILE_VAR})",
                file.display()
            )
        })?;
        tracing::warn!(
            file = %file.display(),
            "made the key the hub's secrets are encrypted with: keep a copy of it apart from \
             the database backups, which cannot be restored without it"
        );
        Ok(key)
    }
}

/// The key file's mode: readable by every user of the container, writable by
/// its owner. The plain hub image runs as uid 65532 and the VPN one as root
/// without `CAP_DAC_OVERRIDE`: each must read the key the other made, when an
/// install turns VPN mode on or off. Only the hub's containers mount its
/// volume, and Docker keeps volumes in a directory only root can enter.
#[cfg(unix)]
const KEY_FILE_MODE: u32 = 0o644;

/// Writes the key through a temporary file, so that no half-written key is
/// ever left at `path`.
fn write_key_file(path: &Path, text: &str) -> std::io::Result<()> {
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty());
    if let Some(dir) = dir {
        std::fs::create_dir_all(dir)?;
    }
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".tmp");
    let tmp = path.with_file_name(name);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, KEY_FILE_MODE);
    let mut file = options.open(&tmp)?;
    // Whatever the umask, and whatever an older `.tmp` left there.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(KEY_FILE_MODE))?;
    }
    file.write_all(format!("{text}\n").as_bytes())?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, path)?;
    #[cfg(unix)]
    if let Some(dir) = dir {
        std::fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// Loads the hub's key for [`seal`] and [`open`]; see [`prepare`].
pub async fn init(db: &PgPool) -> anyhow::Result<()> {
    let key = prepare(db, &KeySource::from_env()).await?;
    if KEY.set(key).is_err() {
        bail!("the secret key is already loaded");
    }
    Ok(())
}

/// The key of `source`, checked against the database: made when there is
/// none and the database has nothing encrypted yet, refused when it is not
/// the one the database's secrets are encrypted with. Then encrypts the
/// secrets stored in clear (by a hub older than this module).
pub async fn prepare(db: &PgPool, source: &KeySource) -> anyhow::Result<SecretKey> {
    let mut tx = db.begin().await?;
    // One process at a time: a hub and a CLI command started together make
    // one key, and encrypt each value once.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('hinoko-secret-key'))")
        .execute(&mut *tx)
        .await?;
    let check: Option<Vec<u8>> = sqlx::query_scalar("SELECT sealed FROM secret_key_check")
        .fetch_optional(&mut *tx)
        .await?;
    let key = match (source.load()?, &check) {
        (Some(key), Some(check)) => {
            if key.open(Column::Check, check).is_err() {
                bail!(
                    "{} is not the key the hub's secrets in the database are encrypted with: \
                     give the hub the key it had before ({DOCS})",
                    source.describe()
                );
            }
            key
        }
        (Some(key), None) => key,
        (None, Some(_)) => {
            let missing = match &source.file {
                Some(file) => format!("the key file {} is missing", file.display()),
                None => format!("neither {KEY_VAR} nor {KEY_FILE_VAR} is set"),
            };
            bail!(
                "the hub's secrets in the database are encrypted, but {missing}: set {KEY_VAR} \
                 to the key, or put its file back ({DOCS})"
            );
        }
        (None, None) => source.create()?,
    };
    if check.is_none() {
        sqlx::query("INSERT INTO secret_key_check (sealed) VALUES ($1)")
            .bind(key.seal(Column::Check, CHECK))
            .execute(&mut *tx)
            .await?;
    }
    let sealed = seal_cleartext(&mut tx, &key).await?;
    tx.commit().await?;
    if sealed > 0 {
        tracing::info!(
            values = sealed,
            "encrypted the secrets an older hub stored in clear"
        );
    }
    Ok(key)
}

/// The binary columns that hold secrets: what reads them, and what replaces
/// one value.
const BINARY_COLUMNS: [(Column, &str, &str); 3] = [
    (
        Column::TunnelCaKey,
        "SELECT key_der FROM tunnel_ca FOR UPDATE",
        "UPDATE tunnel_ca SET key_der = $1 WHERE key_der = $2",
    ),
    (
        Column::OidcSigningKey,
        "SELECT private_der FROM oidc_keys FOR UPDATE",
        "UPDATE oidc_keys SET private_der = $1 WHERE private_der = $2",
    ),
    (
        Column::TotpSecret,
        "SELECT secret FROM user_totp FOR UPDATE",
        "UPDATE user_totp SET secret = $1 WHERE secret = $2",
    ),
];

/// The same for the text columns.
const TEXT_COLUMNS: [(Column, &str, &str); 4] = [
    (
        Column::VpnHubKey,
        "SELECT private_key FROM vpn_hub FOR UPDATE",
        "UPDATE vpn_hub SET private_key = $1 WHERE private_key = $2",
    ),
    (
        Column::TunnelCertificateKey,
        "SELECT key FROM tunnel_certificates FOR UPDATE",
        "UPDATE tunnel_certificates SET key = $1 WHERE key = $2",
    ),
    (
        Column::ChannelUrl,
        "SELECT url FROM notification_channels WHERE url IS NOT NULL FOR UPDATE",
        "UPDATE notification_channels SET url = $1 WHERE url = $2",
    ),
    (
        Column::ChannelToken,
        "SELECT token FROM notification_channels WHERE token IS NOT NULL FOR UPDATE",
        "UPDATE notification_channels SET token = $1 WHERE token = $2",
    ),
];

/// Encrypts every secret stored in clear; returns how many there were.
async fn seal_cleartext(tx: &mut PgConnection, key: &SecretKey) -> sqlx::Result<u64> {
    let mut sealed = 0;
    for (column, select, update) in BINARY_COLUMNS {
        let values: Vec<Vec<u8>> = sqlx::query_scalar(select).fetch_all(&mut *tx).await?;
        for value in values.iter().filter(|v| !is_sealed(v)) {
            sealed += sqlx::query(update)
                .bind(key.seal(column, value))
                .bind(value)
                .execute(&mut *tx)
                .await?
                .rows_affected();
        }
    }
    for (column, select, update) in TEXT_COLUMNS {
        let values: Vec<String> = sqlx::query_scalar(select).fetch_all(&mut *tx).await?;
        for value in values.iter().filter(|v| !is_sealed_text(v)) {
            sealed += sqlx::query(update)
                .bind(key.seal_text(column, value))
                .bind(value)
                .execute(&mut *tx)
                .await?
                .rows_affected();
        }
    }
    Ok(sealed)
}

#[cfg(test)]
pub(crate) mod tests;
