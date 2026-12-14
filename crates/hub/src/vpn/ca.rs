//! The hub's certificate authority, for the protected domains it serves
//! inside its tunnel (see `relay`): a public authority would have to reach
//! those names, and would publish them in its certificate logs. Devices of
//! the tunnel trust its root once (`GET /api/vpn/ca.crt`, `vpn ca`).
//!
//! An ECDSA P-256 root valid ten years, made on first use; a certificate of
//! 90 days for each name, made when a proxy needs it and again 30 days before
//! it ends. The root may only sign server certificates: it is not allowed to
//! make other authorities.

use std::collections::HashMap;

use chrono::{DateTime, Duration, Utc};
use hinoko_protocol::TunnelCertificate;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType, SerialNumber,
};
use sqlx::PgPool;
use time::OffsetDateTime;

use crate::secrets::{self, Column};

/// The root's name, as devices show it in their trusted certificates.
const ROOT_NAME: &str = "hinoko tunnel";
const ROOT_LIFE: Duration = Duration::days(3_653);
const CERT_LIFE: Duration = Duration::days(90);
/// A certificate is reissued when it has less than this left.
const RENEW_BEFORE: Duration = Duration::days(30);
/// Validity starts this much in the past, for devices whose clock is late.
const BACKDATE: Duration = Duration::hours(1);

/// The root: its certificate (PEM) and the key that signs with it.
pub struct Root {
    pub certificate: String,
    key: KeyPair,
}

/// What a certificate of the root says about its issuer: the root's own
/// subject, key usages and key identifier, all fixed.
fn root_params() -> CertificateParams {
    let mut params = CertificateParams::default();
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, ROOT_NAME);
    params.distinguished_name = name;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params
}

/// The root, made and stored on first use.
pub async fn root(db: &PgPool) -> anyhow::Result<Root> {
    if let Some(root) = stored_root(db).await? {
        return Ok(root);
    }
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut params = root_params();
    validity(&mut params, Utc::now(), ROOT_LIFE)?;
    let certificate = params.self_signed(&key)?.pem();
    let mut tx = db.begin().await?;
    let made = sqlx::query(
        "INSERT INTO tunnel_ca (id, key_der, certificate) VALUES (true, $1, $2)
         ON CONFLICT DO NOTHING",
    )
    .bind(secrets::seal(Column::TunnelCaKey, &key.serialize_der()))
    .bind(&certificate)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if made > 0 {
        // Signed by a root that is gone: not trusted anywhere.
        sqlx::query("DELETE FROM tunnel_certificates")
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    // Another process may have made one first: theirs is the one.
    stored_root(db)
        .await?
        .ok_or_else(|| anyhow::anyhow!("the tunnel's root certificate was not stored"))
}

async fn stored_root(db: &PgPool) -> anyhow::Result<Option<Root>> {
    let row: Option<(Vec<u8>, String)> =
        sqlx::query_as("SELECT key_der, certificate FROM tunnel_ca")
            .fetch_optional(db)
            .await?;
    row.map(|(key, certificate)| {
        Ok(Root {
            certificate,
            key: KeyPair::try_from(secrets::open(Column::TunnelCaKey, &key)?)?,
        })
    })
    .transpose()
}

/// The certificates of `hostnames` (names or wildcards), in their order:
/// the stored ones, or new ones when they are missing or ending.
pub async fn certificates(
    db: &PgPool,
    hostnames: &[String],
) -> anyhow::Result<Vec<TunnelCertificate>> {
    if hostnames.is_empty() {
        return Ok(Vec::new());
    }
    let now = Utc::now();
    let stored: Vec<(String, String, String, DateTime<Utc>)> = sqlx::query_as(
        "SELECT hostname, certificate, key, not_after FROM tunnel_certificates
         WHERE hostname = ANY($1)",
    )
    .bind(hostnames)
    .fetch_all(db)
    .await?;
    let mut stored: HashMap<String, TunnelCertificate> = stored
        .into_iter()
        .filter(|(_, _, _, not_after)| *not_after - now > RENEW_BEFORE)
        .map(|(hostname, certificate, key, _)| {
            let cert = TunnelCertificate {
                hostname: hostname.clone(),
                certificate,
                key: secrets::open_text(Column::TunnelCertificateKey, &key)?,
            };
            Ok((hostname, cert))
        })
        .collect::<Result<_, secrets::Unreadable>>()?;
    let mut root = None;
    let mut out = Vec::with_capacity(hostnames.len());
    for hostname in hostnames {
        if let Some(cert) = stored.remove(hostname) {
            out.push(cert);
            continue;
        }
        if root.is_none() {
            root = Some(self::root(db).await?);
        }
        let root = root.as_ref().expect("the root was just read");
        let (cert, not_after) = issue(root, hostname, now)?;
        sqlx::query(
            "INSERT INTO tunnel_certificates (hostname, certificate, key, not_after)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (hostname) DO UPDATE
             SET certificate = EXCLUDED.certificate, key = EXCLUDED.key,
                 not_after = EXCLUDED.not_after",
        )
        .bind(hostname)
        .bind(&cert.certificate)
        .bind(secrets::seal_text(Column::TunnelCertificateKey, &cert.key))
        .bind(not_after)
        .execute(db)
        .await?;
        out.push(cert);
    }
    Ok(out)
}

/// A server certificate for `hostname`, signed by `root`, and its end.
fn issue(
    root: &Root,
    hostname: &str,
    now: DateTime<Utc>,
) -> anyhow::Result<(TunnelCertificate, DateTime<Utc>)> {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut params = CertificateParams::default();
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, hostname);
    params.distinguished_name = name;
    params.subject_alt_names = vec![SanType::DnsName(hostname.try_into()?)];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.use_authority_key_identifier_extension = true;
    let not_after = validity(&mut params, now, CERT_LIFE)?;
    let issuer = Issuer::new(root_params(), &root.key);
    let certificate = params.signed_by(&key, &issuer)?.pem();
    let cert = TunnelCertificate {
        hostname: hostname.to_owned(),
        certificate,
        key: key.serialize_pem(),
    };
    Ok((cert, not_after))
}

/// Sets a random serial number and the validity, from a little before `now`
/// for `life`; returns its end.
fn validity(
    params: &mut CertificateParams,
    now: DateTime<Utc>,
    life: Duration,
) -> anyhow::Result<DateTime<Utc>> {
    let mut serial = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut serial);
    // Positive, and as long as it looks.
    serial[0] = (serial[0] & 0x7f) | 0x40;
    params.serial_number = Some(SerialNumber::from_slice(&serial));
    let not_after = now + life;
    params.not_before = OffsetDateTime::from_unix_timestamp((now - BACKDATE).timestamp())?;
    params.not_after = OffsetDateTime::from_unix_timestamp(not_after.timestamp())?;
    Ok(not_after)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rustls::{
        RootCertStore,
        client::{WebPkiServerVerifier, danger::ServerCertVerifier},
        pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
    };

    use super::*;

    fn fresh_root() -> Root {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = root_params();
        validity(&mut params, Utc::now(), ROOT_LIFE).unwrap();
        Root {
            certificate: params.self_signed(&key).unwrap().pem(),
            key,
        }
    }

    /// Verifies `cert` for `name` like a browser that trusts `root` would.
    #[allow(deprecated)] // `ring` without post-quantum key exchange: no handshake here
    fn verify(root: &Root, cert: &TunnelCertificate, name: &str) -> Result<(), rustls::Error> {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(root.certificate.as_bytes()).unwrap())
            .unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .unwrap();
        let leaf = CertificateDer::from_pem_slice(cert.certificate.as_bytes()).unwrap();
        verifier
            .verify_server_cert(
                &leaf,
                &[],
                &ServerName::try_from(name.to_owned()).unwrap(),
                &[],
                UnixTime::now(),
            )
            .map(|_| ())
    }

    #[test]
    fn issues_certificates_its_root_vouches_for() {
        let root = fresh_root();
        let (cert, not_after) = issue(&root, "app.example.com", Utc::now()).unwrap();
        assert!(not_after - Utc::now() > Duration::days(89));
        verify(&root, &cert, "app.example.com").unwrap();
        assert!(
            verify(&root, &cert, "other.example.com").is_err(),
            "only for its own name"
        );
        assert!(cert.key.contains("BEGIN PRIVATE KEY"));

        let (wildcard, _) = issue(&root, "*.apps.example.com", Utc::now()).unwrap();
        verify(&root, &wildcard, "one.apps.example.com").unwrap();
        assert!(verify(&root, &wildcard, "two.one.apps.example.com").is_err());

        let other = fresh_root();
        assert!(verify(&other, &cert, "app.example.com").is_err());
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn keeps_one_root_and_reissues_ending_certificates(db: PgPool) {
        let first = root(&db).await.unwrap();
        assert_eq!(root(&db).await.unwrap().certificate, first.certificate);

        let names = vec!["b.example.com".to_owned(), "*.a.example.com".to_owned()];
        let issued = certificates(&db, &names).await.unwrap();
        let hostnames: Vec<&str> = issued.iter().map(|c| c.hostname.as_str()).collect();
        assert_eq!(hostnames, ["b.example.com", "*.a.example.com"]);
        verify(&first, &issued[0], "b.example.com").unwrap();
        // Stored: the same ones next time.
        assert_eq!(certificates(&db, &names).await.unwrap(), issued);

        // One getting close to its end is replaced.
        sqlx::query("UPDATE tunnel_certificates SET not_after = now() + interval '10 days' WHERE hostname = 'b.example.com'")
            .execute(&db)
            .await
            .unwrap();
        let again = certificates(&db, &names).await.unwrap();
        assert_ne!(again[0], issued[0]);
        assert_eq!(again[1], issued[1]);
        verify(&first, &again[0], "b.example.com").unwrap();
    }
}
