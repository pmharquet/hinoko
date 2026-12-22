use super::*;

/// The key [`key`] uses in tests.
pub fn test_key_text() -> String {
    STANDARD.encode([0x42u8; KEY_LEN])
}

fn source(value: &str) -> KeySource {
    KeySource {
        value: Some(value.to_owned()),
        file: None,
    }
}

fn other_key_text() -> String {
    STANDARD.encode([0x17u8; KEY_LEN])
}

#[test]
fn opens_what_it_sealed() {
    let key = SecretKey::parse(&test_key_text()).unwrap();
    let sealed = key.seal(Column::TotpSecret, b"twenty bytes secret!");
    assert!(sealed.starts_with(PREFIX.as_bytes()));
    assert!(!sealed.windows(20).any(|w| w == b"twenty bytes secret!"));
    assert_eq!(
        key.open(Column::TotpSecret, &sealed).unwrap(),
        b"twenty bytes secret!"
    );
    // A fresh nonce each time.
    assert_ne!(
        sealed,
        key.seal(Column::TotpSecret, b"twenty bytes secret!")
    );

    let text = key.seal_text(
        Column::VpnHubKey,
        "aGVsbG8gd2lyZWd1YXJkIGtleSBoZXJlIDEyMzQ1Ng==",
    );
    assert!(text.starts_with(PREFIX));
    assert!(!text.contains("aGVsbG8"));
    assert_eq!(
        key.open_text(Column::VpnHubKey, &text).unwrap(),
        "aGVsbG8gd2lyZWd1YXJkIGtleSBoZXJlIDEyMzQ1Ng=="
    );
}

#[test]
fn refuses_another_key_another_column_or_an_altered_value() {
    let key = SecretKey::parse(&test_key_text()).unwrap();
    let other = SecretKey::parse(&other_key_text()).unwrap();
    let sealed = key.seal(Column::OidcSigningKey, b"0\x82 private key");
    assert!(other.open(Column::OidcSigningKey, &sealed).is_err());
    assert!(key.open(Column::TunnelCaKey, &sealed).is_err());
    let mut altered = sealed.clone();
    *altered.last_mut().unwrap() ^= 1;
    assert!(key.open(Column::OidcSigningKey, &altered).is_err());
    assert!(
        key.open(Column::OidcSigningKey, b"0\x82 private key")
            .is_err()
    );

    let text = key.seal_text(Column::TunnelCertificateKey, "-----BEGIN PRIVATE KEY-----");
    assert!(
        other
            .open_text(Column::TunnelCertificateKey, &text)
            .is_err()
    );
    assert!(
        key.open_text(Column::TunnelCertificateKey, "-----BEGIN PRIVATE KEY-----")
            .is_err()
    );
    assert!(
        key.open_text(Column::TunnelCertificateKey, "enc:v1:%%%")
            .is_err()
    );
}

#[test]
fn tells_a_sealed_value_from_one_in_clear() {
    let key = SecretKey::parse(&test_key_text()).unwrap();
    assert!(is_sealed(&key.seal(Column::TotpSecret, b"")));
    // A TOTP secret in clear (20 bytes) that happens to start like one.
    let mut clear = PREFIX.as_bytes().to_vec();
    clear.resize(20, 7);
    assert!(!is_sealed(&clear));
    assert!(!is_sealed(b"0\x82\x04\xa4"));
    assert!(!is_sealed_text("-----BEGIN PRIVATE KEY-----"));
    assert!(!is_sealed_text(
        "aGVsbG8gd2lyZWd1YXJkIGtleSBoZXJlIDEyMzQ1Ng=="
    ));
}

#[test]
fn reads_a_key_in_base64_only() {
    assert!(SecretKey::parse(&format!("  {}\n", test_key_text())).is_ok());
    assert!(SecretKey::parse("").is_err());
    assert!(SecretKey::parse("not base64!").is_err());
    assert!(SecretKey::parse(&STANDARD.encode([1u8; 16])).is_err());
    let (key, text) = SecretKey::generate().unwrap();
    let again = SecretKey::parse(&text).unwrap();
    assert_eq!(
        again
            .open(Column::Check, &key.seal(Column::Check, CHECK))
            .unwrap(),
        CHECK
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn refuses_a_wrong_or_missing_key(db: PgPool) {
    let key = prepare(&db, &source(&test_key_text())).await.unwrap();
    // The same key again: fine.
    prepare(&db, &source(&test_key_text())).await.unwrap();

    let err = prepare(&db, &source(&other_key_text()))
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("is not the key"), "{err}");

    let none = KeySource {
        value: None,
        file: None,
    };
    let err = prepare(&db, &none).await.err().unwrap().to_string();
    assert!(err.contains("are encrypted, but"), "{err}");

    let file = std::env::temp_dir().join(format!("hinoko-{}/secret.key", uuid::Uuid::new_v4()));
    let missing = KeySource {
        value: None,
        file: Some(file.clone()),
    };
    let err = prepare(&db, &missing).await.err().unwrap().to_string();
    assert!(err.contains("is missing"), "{err}");
    // Nothing was made in its place.
    assert!(!file.exists());

    let check: Vec<u8> = sqlx::query_scalar("SELECT sealed FROM secret_key_check")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(key.open(Column::Check, &check).unwrap(), CHECK);
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Every secret column, as stored.
async fn stored(db: &PgPool) -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    for (_, select, _) in BINARY_COLUMNS {
        let select = select.trim_end_matches(" FOR UPDATE");
        let values: Vec<Vec<u8>> = sqlx::query_scalar(select).fetch_all(db).await.unwrap();
        all.extend(values);
    }
    for (_, select, _) in TEXT_COLUMNS {
        let select = select.trim_end_matches(" FOR UPDATE");
        let values: Vec<String> = sqlx::query_scalar(select).fetch_all(db).await.unwrap();
        all.extend(values.into_iter().map(String::into_bytes));
    }
    all
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn encrypts_what_an_older_hub_stored_in_clear(db: PgPool) {
    use crate::{
        accounts::{totp, twofactor},
        vpn,
    };

    // What a hub without encryption stored.
    let wireguard = vpn::keys::generate().unwrap().private;
    sqlx::query("INSERT INTO vpn_hub (id, private_key) VALUES (true, $1)")
        .bind(&wireguard)
        .execute(&db)
        .await
        .unwrap();
    let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    sqlx::query(
        "INSERT INTO tunnel_ca (id, key_der, certificate, zones, not_after)
             VALUES (true, $1, 'root', '{example.com}', now() + interval '1 year')",
    )
    .bind(ca_key.serialize_der())
    .execute(&db)
    .await
    .unwrap();
    sqlx::query("UPDATE settings SET tunnel_zones = '{example.com}'")
        .execute(&db)
        .await
        .unwrap();
    let cert_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .unwrap()
        .serialize_pem();
    sqlx::query(
        "INSERT INTO tunnel_certificates (hostname, certificate, key, not_after)
             VALUES ('a.example.com', 'cert', $1, now() + interval '60 days')",
    )
    .bind(&cert_key)
    .execute(&db)
    .await
    .unwrap();
    let signing_key = b"0\x82\x04\xa4 an RSA key in clear".to_vec();
    sqlx::query("INSERT INTO oidc_keys (kid, private_der, n, e) VALUES ('k1', $1, 'n', 'e')")
        .bind(&signing_key)
        .execute(&db)
        .await
        .unwrap();
    let user = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, username, password_hash, role) VALUES ($1, 'ada', 'x', 'admin')",
    )
    .bind(user)
    .execute(&db)
    .await
    .unwrap();
    let totp_secret = totp::new_secret();
    sqlx::query("INSERT INTO user_totp (user_id, secret, enabled_at) VALUES ($1, $2, now())")
        .bind(user)
        .bind(&totp_secret)
        .execute(&db)
        .await
        .unwrap();

    let channel_url = "https://ntfy.example.com/s3cr3t-topic";
    sqlx::query(
        "INSERT INTO notification_channels (id, name, kind, min_severity, url, token)
             VALUES ($1, 'ops', 'ntfy', 'info', $2, 'tk_s3cr3t')",
    )
    .bind(uuid::Uuid::new_v4())
    .bind(channel_url)
    .execute(&db)
    .await
    .unwrap();

    prepare(&db, &source(&test_key_text())).await.unwrap();

    // Nothing left in clear.
    let after = stored(&db).await;
    assert_eq!(after.len(), 7);
    for value in &after {
        assert!(value.starts_with(PREFIX.as_bytes()));
        for clear in [
            wireguard.as_bytes(),
            &ca_key.serialize_der(),
            cert_key.as_bytes(),
            "BEGIN PRIVATE KEY".as_bytes(),
            &signing_key,
            &totp_secret,
            b"s3cr3t",
        ] {
            assert!(!contains(value, clear));
        }
    }
    // A second start changes nothing.
    prepare(&db, &source(&test_key_text())).await.unwrap();
    assert_eq!(stored(&db).await, after);

    // And the hub reads them as before.
    assert_eq!(vpn::store::hub_private_key(&db).await.unwrap(), wireguard);
    assert_eq!(vpn::ca::root(&db).await.unwrap().certificate, "root");
    let certs = vpn::ca::certificates(&db, &["a.example.com".to_owned()])
        .await
        .unwrap();
    assert_eq!(certs[0].key, cert_key);
    let sealed: Vec<u8> = sqlx::query_scalar("SELECT private_der FROM oidc_keys")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(open(Column::OidcSigningKey, &sealed).unwrap(), signing_key);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let code = totp::code_at(&totp_secret, totp::step_at(now));
    assert_eq!(
        twofactor::check_code(&db, user, &code).await.unwrap(),
        twofactor::Checked::Totp
    );
    let (url, token): (String, String) =
        sqlx::query_as("SELECT url, token FROM notification_channels")
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(open_text(Column::ChannelUrl, &url).unwrap(), channel_url);
    assert_eq!(
        open_text(Column::ChannelToken, &token).unwrap(),
        "tk_s3cr3t"
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn makes_the_key_file_on_first_start_and_reads_it_after(db: PgPool) {
    let dir = std::env::temp_dir().join(format!("hinoko-{}", uuid::Uuid::new_v4()));
    let file = dir.join("secret.key");
    let source = KeySource {
        value: None,
        file: Some(file.clone()),
    };
    let first = prepare(&db, &source).await.unwrap();
    let text = std::fs::read_to_string(&file).unwrap();
    assert_eq!(text.trim().len(), 44);
    // Readable by the other hub image's user too, whatever the umask.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o644);
    }
    let again = prepare(&db, &source).await.unwrap();
    let sealed = first.seal(Column::TotpSecret, b"secret");
    assert_eq!(again.open(Column::TotpSecret, &sealed).unwrap(), b"secret");
    // HINOKO_SECRET_KEY wins over the file.
    let both = KeySource {
        value: Some(text.clone()),
        file: Some(dir.join("elsewhere.key")),
    };
    prepare(&db, &both).await.unwrap();
    assert!(!dir.join("elsewhere.key").exists());
    assert!(both.stray_file().is_none());
    // The file holds the same key, written otherwise: not a stray one.
    let same = KeySource {
        value: Some(format!(" {} ", text.trim())),
        file: Some(file.clone()),
    };
    assert!(same.stray_file().is_none());
    // The file holds a key the hub made before HINOKO_SECRET_KEY was set.
    let stray = KeySource {
        value: Some(other_key_text()),
        file: Some(file.clone()),
    };
    assert_eq!(stray.stray_file(), Some(file.as_path()));

    // Neither set, nothing encrypted yet: nothing to make the key in.
    let fresh = KeySource {
        value: None,
        file: None,
    };
    sqlx::query("DELETE FROM secret_key_check")
        .execute(&db)
        .await
        .unwrap();
    let err = prepare(&db, &fresh).await.err().unwrap().to_string();
    assert!(err.contains(KEY_FILE_VAR), "{err}");
    std::fs::remove_dir_all(&dir).unwrap();
}
