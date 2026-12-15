//! The hub's certificate authority, for the protected domains it serves
//! inside its tunnel (see `relay`): a public authority would have to reach
//! those names, and would publish them in its certificate logs. Devices of
//! the tunnel trust its root once (`GET /api/vpn/ca.crt`, `vpn ca`).
//!
//! The root vouches only for the tunnel's zones (see `zones`): it carries
//! them as Name Constraints, which devices check, and the hub issues no
//! certificate for a name outside them. It may only sign server
//! certificates for names: no other authority, no address.
//!
//! An ECDSA P-256 root valid two years, made once zones are declared and
//! made again when they change, or 90 days before its end, so that its
//! certificates never outlive it; a certificate of 90 days for each name,
//! made when a proxy needs it and again 30 days before it ends.

use std::collections::HashMap;

use hinoko_protocol::{Timestamp, TunnelCertificate};
use rcgen::{
    BasicConstraints, CertificateParams, CidrSubnet, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    NameConstraints, PKCS_ECDSA_P256_SHA256, SanType, SerialNumber,
};
use sqlx::{PgExecutor, PgPool};
use time::{Duration, OffsetDateTime};

use super::zones::{self, Zones};
use crate::secrets::{self, Column};

/// The root's name, as devices show it in their trusted certificates.
const ROOT_NAME: &str = "hinoko tunnel";
const ROOT_LIFE: Duration = Duration::days(730);
const CERT_LIFE: Duration = Duration::days(90);
/// A certificate is reissued when it has less than this left.
const RENEW_BEFORE: Duration = Duration::days(30);
/// Validity starts this much in the past, for devices whose clock is late.
const BACKDATE: Duration = Duration::hours(1);

/// The root: its certificate (PEM), the key that signs with it, and what it
/// vouches for.
pub struct Root {
    pub certificate: String,
    key: KeyPair,
    pub zones: Zones,
    pub not_after: Timestamp,
}

impl std::fmt::Debug for Root {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Root")
            .field("zones", &self.zones)
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

impl Root {
    /// When the hub makes a new one: the certificates it signs end before it.
    pub fn replaced_at(&self) -> Timestamp {
        self.not_after - CERT_LIFE
    }

    /// Whether it is the one to sign with, for `zones` at `now`.
    fn serves(&self, zones: &Zones, now: Timestamp) -> bool {
        self.zones == *zones && now < self.replaced_at()
    }
}

/// No zone is declared: there is no root, and no name to vouch for.
#[derive(Debug)]
pub struct NoZones;

impl std::fmt::Display for NoZones {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the tunnel has no zone")
    }
}

impl std::error::Error for NoZones {}

/// What a certificate of the root says about its issuer: the root's own
/// subject, key usages and key identifier, all fixed, and the zones it may
/// vouch for.
fn root_params(zones: &Zones) -> CertificateParams {
    let mut params = CertificateParams::default();
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, ROOT_NAME);
    params.distinguished_name = name;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.name_constraints = Some(NameConstraints {
        permitted_subtrees: zones
            .as_slice()
            .iter()
            .map(|zone| GeneralSubtree::DnsName(zone.clone()))
            .collect(),
        // Names only: the zones say nothing about addresses, so none at all.
        excluded_subtrees: vec![
            GeneralSubtree::IpAddress(CidrSubnet::V4([0; 4], [0; 4])),
            GeneralSubtree::IpAddress(CidrSubnet::V6([0; 16], [0; 16])),
        ],
    });
    params
}

/// A new root for `zones`, from `now`.
fn make_root(zones: &Zones, now: Timestamp) -> anyhow::Result<Root> {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut params = root_params(zones);
    let not_after = validity(&mut params, now, ROOT_LIFE)?;
    Ok(Root {
        certificate: params.self_signed(&key)?.pem(),
        key,
        zones: zones.clone(),
        not_after,
    })
}

/// The root of the declared zones: the stored one, or a new one when there is
/// none, when it was made for other zones or when it ends soon. A new root
/// replaces the stored one and the certificates it signed. `NoZones` when no
/// zone is declared.
pub async fn root(db: &PgPool) -> anyhow::Result<Root> {
    let now = Timestamp::now();
    let zones = zones::load(db).await?;
    if zones.is_empty() {
        return Err(NoZones.into());
    }
    if let Some(root) = stored_root(db).await?.filter(|r| r.serves(&zones, now)) {
        return Ok(root);
    }
    let mut tx = db.begin().await?;
    // One process makes it; another one waits here, then reads it.
    sqlx::query("LOCK TABLE tunnel_ca IN SHARE ROW EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await?;
    let zones = zones::load(&mut *tx).await?;
    if zones.is_empty() {
        return Err(NoZones.into());
    }
    if let Some(root) = stored_root(&mut *tx)
        .await?
        .filter(|r| r.serves(&zones, now))
    {
        tx.commit().await?;
        return Ok(root);
    }
    let root = make_root(&zones, now)?;
    sqlx::query(
        "INSERT INTO tunnel_ca (id, key_der, certificate, zones, not_after)
         VALUES (true, $1, $2, $3, $4)
         ON CONFLICT (id) DO UPDATE
         SET key_der = EXCLUDED.key_der, certificate = EXCLUDED.certificate,
             zones = EXCLUDED.zones, not_after = EXCLUDED.not_after, created_at = now()",
    )
    .bind(secrets::seal(
        Column::TunnelCaKey,
        &root.key.serialize_der(),
    ))
    .bind(&root.certificate)
    .bind(root.zones.as_slice())
    .bind(root.not_after)
    .execute(&mut *tx)
    .await?;
    // Signed by a root that is gone: not trusted anywhere.
    sqlx::query("DELETE FROM tunnel_certificates")
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    tracing::info!(zones = ?root.zones.as_slice(), "new root certificate for the tunnel");
    Ok(root)
}

/// The stored root, as its row holds it.
#[derive(sqlx::FromRow)]
struct StoredRoot {
    key_der: Vec<u8>,
    certificate: String,
    zones: Vec<String>,
    not_after: Timestamp,
}

async fn stored_root(db: impl PgExecutor<'_>) -> anyhow::Result<Option<Root>> {
    let row: Option<StoredRoot> =
        sqlx::query_as("SELECT key_der, certificate, zones, not_after FROM tunnel_ca")
            .fetch_optional(db)
            .await?;
    row.map(|row| {
        Ok(Root {
            certificate: row.certificate,
            key: KeyPair::try_from(secrets::open(Column::TunnelCaKey, &row.key_der)?)?,
            zones: zones::of_root(row.zones),
            not_after: row.not_after,
        })
    })
    .transpose()
}

/// The certificates of those of `hostnames` (names or wildcards) the root
/// vouches for, in their order: the stored ones, or new ones when they are
/// missing or ending. Names outside the tunnel's zones get none.
pub async fn certificates(
    db: &PgPool,
    hostnames: &[String],
) -> anyhow::Result<Vec<TunnelCertificate>> {
    if hostnames.is_empty() {
        return Ok(Vec::new());
    }
    // The root first: certificates of a root it replaces go with it.
    let root = match root(db).await {
        Ok(root) => root,
        Err(err) if err.is::<NoZones>() => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };
    let hostnames: Vec<String> = hostnames
        .iter()
        .filter(|h| root.zones.covers(h))
        .cloned()
        .collect();
    let now = Timestamp::now();
    let stored: Vec<(String, String, String, Timestamp)> = sqlx::query_as(
        "SELECT hostname, certificate, key, not_after FROM tunnel_certificates
         WHERE hostname = ANY($1)",
    )
    .bind(&hostnames)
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
    let mut out = Vec::with_capacity(hostnames.len());
    for hostname in hostnames {
        if let Some(cert) = stored.remove(&hostname) {
            out.push(cert);
            continue;
        }
        let (cert, not_after) = issue(&root, &hostname, now)?;
        sqlx::query(
            "INSERT INTO tunnel_certificates (hostname, certificate, key, not_after)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (hostname) DO UPDATE
             SET certificate = EXCLUDED.certificate, key = EXCLUDED.key,
                 not_after = EXCLUDED.not_after",
        )
        .bind(&hostname)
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
    now: Timestamp,
) -> anyhow::Result<(TunnelCertificate, Timestamp)> {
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
    let issuer = Issuer::new(root_params(&root.zones), &root.key);
    let certificate = params.signed_by(&key, &issuer)?.pem();
    let cert = TunnelCertificate {
        hostname: hostname.to_owned(),
        certificate,
        key: key.serialize_pem(),
    };
    Ok((cert, not_after))
}

/// Sets a random serial number and the validity, from a little before `now`
/// for `life`; returns its end, to the second like the certificate's.
fn validity(
    params: &mut CertificateParams,
    now: Timestamp,
    life: Duration,
) -> anyhow::Result<Timestamp> {
    let mut serial = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut serial);
    // Positive, and as long as it looks.
    serial[0] = (serial[0] & 0x7f) | 0x40;
    params.serial_number = Some(SerialNumber::from_slice(&serial));
    let end = (now + life).unix_seconds();
    let not_after = Timestamp::from_unix_seconds(end)
        .ok_or_else(|| anyhow::anyhow!("a certificate's end out of range"))?;
    params.not_before = OffsetDateTime::from_unix_timestamp((now - BACKDATE).unix_seconds())?;
    params.not_after = OffsetDateTime::from_unix_timestamp(end)?;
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
    use x509_parser::{
        extensions::{GeneralName, ParsedExtension},
        prelude::{FromDer, X509Certificate},
    };

    use super::*;

    fn fresh_root(zones: &[&str]) -> Root {
        make_root(&zones::for_tests(zones), Timestamp::now()).unwrap()
    }

    /// Verifies `cert` for `name` like a browser that trusts `root` would.
    #[allow(deprecated)] // `ring` without post-quantum key exchange: no handshake here
    fn verify(root: &Root, cert: &str, name: &str) -> Result<(), rustls::Error> {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(root.certificate.as_bytes()).unwrap())
            .unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .unwrap();
        let leaf = CertificateDer::from_pem_slice(cert.as_bytes()).unwrap();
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

    /// A certificate for `san`, signed with the root's key: what a stolen
    /// key could make, past the checks of `certificates`.
    fn forged(root: &Root, san: SanType) -> String {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::default();
        params.subject_alt_names = vec![san];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        validity(&mut params, Timestamp::now(), CERT_LIFE).unwrap();
        let issuer = Issuer::new(root_params(&root.zones), &root.key);
        params.signed_by(&key, &issuer).unwrap().pem()
    }

    #[test]
    fn issues_certificates_its_root_vouches_for() {
        let root = fresh_root(&["example.com"]);
        let (cert, not_after) = issue(&root, "app.example.com", Timestamp::now()).unwrap();
        assert!(not_after - Timestamp::now() > Duration::days(89));
        verify(&root, &cert.certificate, "app.example.com").unwrap();
        assert!(
            verify(&root, &cert.certificate, "other.example.com").is_err(),
            "only for its own name"
        );
        assert!(cert.key.contains("BEGIN PRIVATE KEY"));

        let (wildcard, _) = issue(&root, "*.apps.example.com", Timestamp::now()).unwrap();
        verify(&root, &wildcard.certificate, "one.apps.example.com").unwrap();
        assert!(verify(&root, &wildcard.certificate, "two.one.apps.example.com").is_err());

        let other = fresh_root(&["example.com"]);
        assert!(verify(&other, &cert.certificate, "app.example.com").is_err());
    }

    #[test]
    fn the_root_carries_its_zones_as_name_constraints() {
        let root = fresh_root(&["example.com", "apps.example.org"]);
        let pem = CertificateDer::from_pem_slice(root.certificate.as_bytes()).unwrap();
        let (_, parsed) = X509Certificate::from_der(&pem).unwrap();
        let constraints = parsed
            .extensions()
            .iter()
            .find_map(|ext| match ext.parsed_extension() {
                ParsedExtension::NameConstraints(nc) => Some((ext.critical, nc)),
                _ => None,
            });
        let (critical, constraints) = constraints.expect("a Name Constraints extension");
        assert!(critical, "devices must not ignore it");
        let permitted: Vec<String> = constraints
            .permitted_subtrees
            .as_ref()
            .unwrap()
            .iter()
            .map(|s| match &s.base {
                GeneralName::DNSName(name) => (*name).to_owned(),
                other => panic!("not a name: {other:?}"),
            })
            .collect();
        assert_eq!(permitted, ["apps.example.org", "example.com"]);
        let excluded = constraints.excluded_subtrees.as_ref().unwrap();
        assert_eq!(excluded.len(), 2, "every IPv4 and IPv6 address");
        assert!(
            excluded
                .iter()
                .all(|s| matches!(s.base, GeneralName::IPAddress(_)))
        );

        // Two years, made again 90 days before its end.
        let life = parsed.validity().not_after.timestamp() - Timestamp::now().unix_seconds();
        assert!((729 * 86_400..=730 * 86_400).contains(&life), "{life}");
        assert_eq!(root.replaced_at(), root.not_after - Duration::days(90));
        let zones = zones::for_tests(&["apps.example.org", "example.com"]);
        assert!(root.serves(&zones, Timestamp::now()));
        assert!(!root.serves(&zones::for_tests(&["example.com"]), Timestamp::now()));
        assert!(!root.serves(&zones, root.replaced_at()));
    }

    #[test]
    fn devices_refuse_what_the_root_signs_outside_its_zones() {
        let root = fresh_root(&["example.com"]);
        let name = |n: &str| SanType::DnsName(n.try_into().unwrap());
        verify(
            &root,
            &forged(&root, name("app.example.com")),
            "app.example.com",
        )
        .unwrap();
        for outside in ["github.com", "example.com.evil.net", "badexample.com"] {
            assert!(
                verify(&root, &forged(&root, name(outside)), outside).is_err(),
                "{outside}"
            );
        }
        let wildcard = forged(&root, name("*.com"));
        assert!(verify(&root, &wildcard, "github.com").is_err());
        let address = std::net::IpAddr::from([10, 73, 0, 1]);
        let ip = forged(&root, SanType::IpAddress(address));
        assert!(
            verify(&root, &ip, "10.73.0.1").is_err(),
            "no address either"
        );
    }

    async fn set_zones(db: &PgPool, zones: &[&str]) {
        zones::save(db, &zones::for_tests(zones)).await.unwrap();
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn keeps_one_root_and_reissues_ending_certificates(db: PgPool) {
        set_zones(&db, &["example.com"]).await;
        let first = root(&db).await.unwrap();
        assert_eq!(root(&db).await.unwrap().certificate, first.certificate);

        let names = vec!["b.example.com".to_owned(), "*.a.example.com".to_owned()];
        let issued = certificates(&db, &names).await.unwrap();
        let hostnames: Vec<&str> = issued.iter().map(|c| c.hostname.as_str()).collect();
        assert_eq!(hostnames, ["b.example.com", "*.a.example.com"]);
        verify(&first, &issued[0].certificate, "b.example.com").unwrap();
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
        verify(&first, &again[0].certificate, "b.example.com").unwrap();
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn vouches_only_for_the_declared_zones(db: PgPool) {
        // No zone: no root, no certificate.
        assert!(root(&db).await.unwrap_err().is::<NoZones>());
        let names = vec!["app.example.com".to_owned(), "github.com".to_owned()];
        assert!(certificates(&db, &names).await.unwrap().is_empty());

        set_zones(&db, &["example.com"]).await;
        let first = root(&db).await.unwrap();
        let issued = certificates(&db, &names).await.unwrap();
        let hostnames: Vec<&str> = issued.iter().map(|c| c.hostname.as_str()).collect();
        assert_eq!(hostnames, ["app.example.com"], "github.com gets none");

        // Other zones: a new root, and the certificates of the old one go.
        set_zones(&db, &["example.com", "example.org"]).await;
        let second = root(&db).await.unwrap();
        assert_ne!(second.certificate, first.certificate);
        let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM tunnel_certificates")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(stored, 0);
        let again = certificates(&db, &names).await.unwrap();
        verify(&second, &again[0].certificate, "app.example.com").unwrap();
        assert!(verify(&first, &again[0].certificate, "app.example.com").is_err());

        // A root close to its end is replaced too.
        sqlx::query("UPDATE tunnel_ca SET not_after = now() + interval '80 days'")
            .execute(&db)
            .await
            .unwrap();
        let third = root(&db).await.unwrap();
        assert_ne!(third.certificate, second.certificate);
        assert!(third.not_after - Timestamp::now() > Duration::days(700));
    }
}
