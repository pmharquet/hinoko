use std::net::{Ipv4Addr, SocketAddr};

use axum::{
    body::Body,
    http::{Request, header},
};
use serde_json::{Value, json};
use tower::ServiceExt;

use super::*;
use crate::api;

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// The addresses banned now.
async fn addresses(db: &PgPool) -> sqlx::Result<Vec<String>> {
    Ok(active(db).await?.into_iter().map(|b| b.address).collect())
}

fn net(text: &str) -> Net {
    Net::parse(text).unwrap()
}

#[test]
fn never_bans_addresses_off_the_internet() {
    for reserved in [
        "10.1.2.3",
        "172.16.0.9",
        "192.168.1.20",
        "127.0.0.1",
        "169.254.10.1",
        "100.64.3.4",
        "0.0.0.0",
        "0.1.2.3",
        "255.255.255.255",
        "224.0.0.251",
        "240.0.0.1",
        "::1",
        "::",
        "fd12:3456::1",
        "fe80::1",
        "ff02::1",
        "::ffff:192.168.1.20",
    ] {
        assert!(is_reserved(ip(reserved)), "{reserved}");
        assert_eq!(
            Protected::default().protection(ip(reserved)),
            Some(Protection::Reserved),
            "{reserved}"
        );
    }
    for public in [
        "203.0.113.7",
        "198.51.100.9",
        "100.128.0.1",
        "8.8.8.8",
        "2001:db8::7",
        "2a01:4f8::1",
    ] {
        assert!(!is_reserved(ip(public)), "{public}");
        assert_eq!(
            Protected::default().protection(ip(public)),
            None,
            "{public}"
        );
    }
}

#[test]
fn never_bans_the_tunnel_the_allowlist_accounts_servers_or_cloudflare() {
    let protected = Protected {
        yours: Some(ip("198.51.100.20")),
        signed_in: vec![ip("198.51.100.30"), ip("2001:db8:aa:bb::")],
        tunnel: vec![
            Net {
                addr: IpAddr::V4(Ipv4Addr::new(10, 8, 0, 1)),
                prefix: 24,
            },
            net("203.0.113.128/25"),
        ],
        endpoints: vec![ip("198.51.100.50"), ip("2001:db8:ee:ff::1")],
        allowlist: vec![net("192.0.2.0/24"), net("2001:db8:ffff::/48")],
        servers: vec![ip("198.51.100.40"), ip("2001:db8:cc:dd::")],
        cdn: vec![net("173.245.48.0/20")],
    };
    let cases = [
        ("198.51.100.20", Some(Protection::Yours)),
        ("::ffff:198.51.100.20", Some(Protection::Yours)),
        ("198.51.100.30", Some(Protection::SignedIn)),
        // The /64 a session signed in from.
        ("2001:db8:aa:bb::1234", Some(Protection::SignedIn)),
        ("2001:db8:aa:bc::1", None),
        ("203.0.113.200", Some(Protection::Tunnel)),
        ("203.0.113.7", None),
        // Where a peer's tunnel comes from, by /64 for IPv6.
        ("198.51.100.50", Some(Protection::Tunnel)),
        ("2001:db8:ee:ff::99", Some(Protection::Tunnel)),
        ("198.51.100.51", None),
        ("192.0.2.77", Some(Protection::Allowlisted)),
        ("2001:db8:ffff:1::9", Some(Protection::Allowlisted)),
        ("198.51.100.40", Some(Protection::Server)),
        ("2001:db8:cc:dd::9", Some(Protection::Server)),
        ("173.245.50.1", Some(Protection::Cdn)),
        ("198.51.100.21", None),
        // The tunnel's own subnet is private anyway.
        ("10.8.0.7", Some(Protection::Reserved)),
    ];
    for (address, wanted) in cases {
        assert_eq!(protected.protection(ip(address)), wanted, "{address}");
    }
    // Your own IPv6 address protects its /64.
    let yours = Protected {
        yours: Some(ip("2001:db8:1:2:3:4:5:6")),
        ..Protected::default()
    };
    assert_eq!(
        yours.protection(ip("2001:db8:1:2::99")),
        Some(Protection::Yours)
    );
}

#[test]
fn tells_the_public_address_behind_a_request() {
    // Off the tunnel: a public address is the caller's, any other hides it.
    assert_eq!(
        public_address(None, ip("198.51.100.20")),
        Some(ip("198.51.100.20"))
    );
    for hidden in ["172.18.0.1", "127.0.0.1", "10.73.0.2", "::1", "fd00::1"] {
        assert_eq!(public_address(None, ip(hidden)), None, "{hidden}");
    }
    // Through the tunnel: where the caller's tunnel comes from.
    let vpn = Vpn::for_tests(true);
    vpn.set_endpoints_for_tests(&[(Ipv4Addr::new(10, 73, 0, 2), "198.51.100.60")]);
    assert_eq!(
        public_address(Some(&vpn), ip("10.73.0.2")),
        Some(ip("198.51.100.60"))
    );
    // A peer whose endpoint isn't known yet, and a network let in.
    assert_eq!(public_address(Some(&vpn), ip("10.73.0.3")), None);
    assert_eq!(public_address(Some(&vpn), ip("172.30.73.2")), None);
    assert_eq!(
        public_address(Some(&vpn), ip("203.0.113.9")),
        Some(ip("203.0.113.9"))
    );
}

#[test]
fn names_the_hosts_the_hub_is_reached_at() {
    let url = |text: &str| Url::parse(text).unwrap();
    let hosts = |url: Option<&Url>, endpoint| hub_hosts(url, endpoint);
    let owned = |list: &[(&str, u16)]| -> Vec<(String, u16)> {
        list.iter().map(|(h, p)| ((*h).to_owned(), *p)).collect()
    };
    assert!(hosts(None, None).is_empty());
    assert_eq!(
        hosts(
            Some(&url("https://hinoko.example.com")),
            Some(("hub.example.com:51000", 51820))
        ),
        owned(&[("hinoko.example.com", 443), ("hub.example.com", 51000)])
    );
    assert_eq!(
        hosts(Some(&url("http://[2001:db8::5]:8080")), None),
        owned(&[("2001:db8::5", 8080)])
    );
    for (endpoint, wanted) in [
        ("198.51.100.5:51000", ("198.51.100.5", 51000)),
        ("[2001:db8::5]:51000", ("2001:db8::5", 51000)),
        ("2001:db8::5", ("2001:db8::5", 51820)),
        ("198.51.100.5", ("198.51.100.5", 51820)),
        ("hub.example.com", ("hub.example.com", 51820)),
    ] {
        assert_eq!(
            hosts(None, Some((endpoint, 51820))),
            owned(&[wanted]),
            "{endpoint}"
        );
    }
}

#[tokio::test]
async fn resolves_the_hub_s_own_addresses() {
    let hosts = hub_hosts(
        Some(&Url::parse("https://198.51.100.5").unwrap()),
        Some(("[2001:db8::5]:51820", 51820)),
    );
    assert_eq!(
        resolve(&hosts).await,
        [ip("198.51.100.5"), ip("2001:db8::5")]
    );
}

#[test]
fn reads_addresses_and_ranges() {
    assert!(net("203.0.113.0/24").contains(ip("203.0.113.255")));
    assert!(!net("203.0.113.0/24").contains(ip("203.0.114.0")));
    assert!(net("203.0.113.9/24").contains(ip("203.0.113.1")));
    assert!(net("203.0.113.7").contains(ip("::ffff:203.0.113.7")));
    assert!(!net("203.0.113.7").contains(ip("203.0.113.8")));
    assert!(net("0.0.0.0/0").contains(ip("8.8.8.8")));
    assert!(!net("0.0.0.0/0").contains(ip("2001:db8::1")));
    assert!(net("2001:db8::/32").contains(ip("2001:db8:ffff::1")));
    for invalid in [
        "",
        "example.com",
        "203.0.113.0/33",
        "203.0.113.0/+8",
        "{env.HOME}",
    ] {
        assert_eq!(Net::parse(invalid), None, "{invalid}");
    }
    assert_eq!(address(" 2001:DB8::7 ").unwrap().to_string(), "2001:db8::7");
    assert_eq!(
        address("::ffff:203.0.113.7").unwrap().to_string(),
        "203.0.113.7"
    );
    assert_eq!(address("203.0.113.0/24"), None);
}

#[test]
fn keeps_each_allowlist_entry_once_and_names_the_invalid_ones() {
    let list = |entries: &[&str]| BanAllowlist {
        entries: entries.iter().map(|e| (*e).to_owned()).collect(),
    };
    assert_eq!(
        validate_allowlist(&list(&[
            "203.0.113.9/24",
            " ",
            "203.0.113.0/24",
            "2001:DB8::1"
        ]))
        .unwrap(),
        ["203.0.113.0/24", "2001:db8::1"]
    );
    let err = validate_allowlist(&list(&["203.0.113.7", "office", "{env.HOME}"])).unwrap_err();
    let wanted = refused("invalid_addresses").with_detail("office, {env.HOME}");
    assert_eq!(format!("{err:?}"), format!("{wanted:?}"));
    let many = BanAllowlist {
        entries: (0..=MAX_BAN_ALLOWLIST)
            .map(|i| format!("2001:db8::{i:x}"))
            .collect(),
    };
    let err = validate_allowlist(&many).unwrap_err();
    assert_eq!(
        format!("{err:?}"),
        format!("{:?}", refused("ban_allowlist_too_long"))
    );
}

#[test]
fn bounds_the_automatic_rule() {
    let rule = |attempts, window_minutes, ban_minutes| AutoBanRule {
        enabled: true,
        attempts,
        window_minutes,
        ban_minutes,
    };
    assert_eq!(validate_rule(rule(10, 10, 1440)).unwrap(), (10, 10, 1440));
    assert_eq!(
        validate_rule(rule(
            MAX_AUTO_BAN_ATTEMPTS,
            MAX_AUTO_BAN_WINDOW_MINUTES,
            MAX_BAN_MINUTES
        ))
        .unwrap(),
        (10_000, 1440, 43_200)
    );
    assert_eq!(validate_rule(rule(1, 1, 1)).unwrap(), (1, 1, 1));
    let code = |rule| format!("{:?}", validate_rule(rule).unwrap_err());
    for wrong in [
        rule(0, 10, 60),
        rule(MAX_AUTO_BAN_ATTEMPTS + 1, 10, 60),
        rule(10, 0, 60),
        rule(10, MAX_AUTO_BAN_WINDOW_MINUTES + 1, 60),
    ] {
        assert_eq!(code(wrong), format!("{:?}", refused("invalid_ban_rule")));
    }
    for wrong in [rule(10, 10, 0), rule(10, 10, MAX_BAN_MINUTES + 1)] {
        assert_eq!(
            code(wrong),
            format!("{:?}", refused("invalid_ban_duration"))
        );
    }
}

// ------------------------------------------------------------ with Postgres

fn hub(pool: &PgPool) -> (AppState, axum::Router) {
    let state = AppState::new(pool.clone(), false);
    let router = axum::Router::new()
        .nest("/api", api::router(state.clone()))
        .with_state(state.clone());
    (state, router)
}

async fn admin(pool: &PgPool, client: Option<&str>) -> String {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, username, password_hash, role) VALUES ($1, $2, 'x', 'admin')",
    )
    .bind(id)
    .bind(format!("admin-{}", &id.to_string()[..8]))
    .execute(pool)
    .await
    .unwrap();
    auth::create_session_from(pool, id, None, client.map(ip))
        .await
        .unwrap()
}

/// A request from `client` (none: no peer known) with the session `token`.
async fn call(
    hub: &axum::Router,
    method: &str,
    uri: &str,
    token: &str,
    client: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::COOKIE, format!("{}={token}", auth::COOKIE_NAME));
    if body.is_some() {
        req = req.header(header::CONTENT_TYPE, "application/json");
    }
    let mut req = req
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap();
    if let Some(client) = client {
        let addr = SocketAddr::new(ip(client), 50_000);
        req.extensions_mut().insert(ConnectInfo(ClientAddr(addr)));
    }
    let response = hub.clone().oneshot(req).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn bans_and_lifts_an_address_and_journals_both(pool: PgPool) {
    let (_, hub) = hub(&pool);
    let me = "198.51.100.20";
    let token = admin(&pool, Some(me)).await;

    let new = json!({ "address": "203.0.113.7", "minutes": 60 });
    let (status, _) = call(&hub, "POST", "/api/bans", &token, Some(me), Some(new)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, overview) = call(&hub, "GET", "/api/bans", &token, Some(me), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(overview["your_address"], me);
    let bans = overview["bans"].as_array().unwrap();
    assert_eq!(bans.len(), 1);
    assert_eq!(bans[0]["address"], "203.0.113.7");
    assert!(bans[0]["by"].as_str().unwrap().starts_with("admin-"));
    let since: Timestamp = bans[0]["since"].as_str().unwrap().parse().unwrap();
    let until: Timestamp = bans[0]["until"].as_str().unwrap().parse().unwrap();
    assert_eq!((until - since).whole_minutes(), 60);
    assert_eq!(addresses(&pool).await.unwrap(), ["203.0.113.7"]);

    // Banned again: a new end, still one ban.
    let again = json!({ "address": "203.0.113.7", "minutes": 5 });
    let (status, _) = call(&hub, "POST", "/api/bans", &token, Some(me), Some(again)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let banned = active(&pool).await.unwrap();
    assert_eq!(banned.len(), 1);
    assert!(banned[0].until < Timestamp::now() + time::Duration::minutes(6));

    let (status, _) = call(
        &hub,
        "DELETE",
        "/api/bans/203.0.113.7",
        &token,
        Some(me),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(addresses(&pool).await.unwrap().is_empty());
    let (status, _) = call(
        &hub,
        "DELETE",
        "/api/bans/203.0.113.7",
        &token,
        Some(me),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let kinds: Vec<String> = sqlx::query_scalar("SELECT kind FROM activity ORDER BY id")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(
        kinds,
        ["address_banned", "address_banned", "address_unbanned"]
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn refuses_to_ban_protected_addresses(pool: PgPool) {
    let state = AppState::new(pool.clone(), false)
        .with_public_url(Some(Url::parse("https://198.51.100.50").unwrap()));
    let hub = axum::Router::new()
        .nest("/api", api::router(state.clone()))
        .with_state(state);
    let me = "198.51.100.20";
    let token = admin(&pool, Some(me)).await;
    // Another account, signed in from elsewhere.
    admin(&pool, Some("198.51.100.30")).await;
    let (status, _) = call(
        &hub,
        "PUT",
        "/api/bans/allowlist",
        &token,
        Some(me),
        Some(json!({ "entries": ["192.0.2.0/24"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    sqlx::query(
        "INSERT INTO servers (id, name, hostname, os, ip, cpu_cores, memory_total, disk_total, \
             agent_version, last_seen) VALUES ($1, 'web-01', 'web-01', 'Linux', '198.51.100.40', \
             1, 1, 1, '0.3.0', now())",
    )
    .bind(Uuid::new_v4())
    .execute(&pool)
    .await
    .unwrap();

    for (address, code) in [
        ("127.0.0.1", "ban_reserved"),
        ("10.8.0.2", "ban_reserved"),
        ("fe80::1", "ban_reserved"),
        (me, "ban_yours"),
        ("198.51.100.30", "ban_signed_in"),
        ("192.0.2.9", "ban_allowlisted"),
        ("198.51.100.40", "ban_server"),
        // The hub's own public address.
        ("198.51.100.50", "ban_server"),
        ("203.0.113.0/24", "invalid_ban_address"),
        ("example.com", "invalid_ban_address"),
    ] {
        let body = json!({ "address": address, "minutes": 60 });
        let (status, error) = call(&hub, "POST", "/api/bans", &token, Some(me), Some(body)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{address}");
        assert_eq!(error["error"], code, "{address}");
    }
    for minutes in [0, MAX_BAN_MINUTES + 1] {
        let body = json!({ "address": "203.0.113.7", "minutes": minutes });
        let (_, error) = call(&hub, "POST", "/api/bans", &token, Some(me), Some(body)).await;
        assert_eq!(error["error"], "invalid_ban_duration", "{minutes}");
    }
    // Without the request's own public address, nothing is banned: none
    // known, or one off the internet that hides it (an SSH tunnel, a
    // reverse proxy the hub doesn't trust).
    for from in [None, Some("172.18.0.1"), Some("127.0.0.1")] {
        let body = json!({ "address": "203.0.113.7", "minutes": 60 });
        let (status, error) = call(&hub, "POST", "/api/bans", &token, from, Some(body)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{from:?}");
        assert_eq!(error["error"], "ban_unknown_client", "{from:?}");
        let (_, overview) = call(&hub, "GET", "/api/bans", &token, from, None).await;
        assert_eq!(overview["your_address"], Value::Null, "{from:?}");
    }
    assert!(addresses(&pool).await.unwrap().is_empty());
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn never_bans_where_the_tunnels_come_from(pool: PgPool) {
    let vpn = Arc::new(Vpn::for_tests(true));
    vpn.set_endpoints_for_tests(&[
        (Ipv4Addr::new(10, 73, 0, 2), "198.51.100.60"),
        (Ipv4Addr::new(10, 73, 0, 3), "198.51.100.61"),
    ]);
    let state = AppState::new(pool.clone(), false).with_vpn(Some(vpn));
    let hub = axum::Router::new()
        .nest("/api", api::router(state.clone()))
        .with_state(state);
    // Signed in through the tunnel, from 10.73.0.2.
    let me = "10.73.0.2";
    let token = admin(&pool, Some(me)).await;
    let (_, overview) = call(&hub, "GET", "/api/bans", &token, Some(me), None).await;
    assert_eq!(overview["your_address"], "198.51.100.60");
    for (address, code) in [
        // Your own tunnel's endpoint, and another peer's.
        ("198.51.100.60", "ban_yours"),
        ("198.51.100.61", "ban_tunnel"),
    ] {
        let body = json!({ "address": address, "minutes": 60 });
        let (status, error) = call(&hub, "POST", "/api/bans", &token, Some(me), Some(body)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{address}");
        assert_eq!(error["error"], code, "{address}");
    }
    // A peer whose endpoint isn't known yet can't tell its own.
    let body = json!({ "address": "203.0.113.7", "minutes": 60 });
    let (_, error) = call(
        &hub,
        "POST",
        "/api/bans",
        &token,
        Some("10.73.0.9"),
        Some(body),
    )
    .await;
    assert_eq!(error["error"], "ban_unknown_client");
    let body = json!({ "address": "203.0.113.7", "minutes": 60 });
    let (status, _) = call(&hub, "POST", "/api/bans", &token, Some(me), Some(body)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(addresses(&pool).await.unwrap(), ["203.0.113.7"]);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn the_allowlist_lifts_the_bans_it_covers(pool: PgPool) {
    let (_, hub) = hub(&pool);
    let me = "198.51.100.20";
    let token = admin(&pool, Some(me)).await;
    for address in ["203.0.113.7", "203.0.113.8", "198.51.100.9"] {
        let body = json!({ "address": address, "minutes": 60 });
        let (status, _) = call(&hub, "POST", "/api/bans", &token, Some(me), Some(body)).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{address}");
    }
    let (status, entries) = call(
        &hub,
        "PUT",
        "/api/bans/allowlist",
        &token,
        Some(me),
        Some(json!({ "entries": ["203.0.113.9/24", "", "2001:DB8::1"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(entries, json!(["203.0.113.0/24", "2001:db8::1"]));
    assert_eq!(addresses(&pool).await.unwrap(), ["198.51.100.9"]);
    let (_, overview) = call(&hub, "GET", "/api/bans", &token, Some(me), None).await;
    assert_eq!(
        overview["allowlist"],
        json!(["203.0.113.0/24", "2001:db8::1"])
    );
    let details: Value =
        sqlx::query_scalar("SELECT details FROM activity WHERE kind = 'ban_allowlist_changed'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(details["lifted"], "203.0.113.7, 203.0.113.8");

    let (status, error) = call(
        &hub,
        "PUT",
        "/api/bans/allowlist",
        &token,
        Some(me),
        Some(json!({ "entries": ["203.0.113.0/24", "office"] })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(error["error"], "invalid_addresses");
    assert_eq!(error["detail"], "office");
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn ended_bans_are_deleted_and_never_sent(pool: PgPool) {
    sqlx::query(
        "INSERT INTO bans (address, since, until) VALUES \
             ('203.0.113.7', now() - interval '2 hours', now() - interval '1 minute'), \
             ('203.0.113.8', now(), now() + interval '1 hour')",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(addresses(&pool).await.unwrap(), ["203.0.113.8"]);
    assert_eq!(delete_ended(&pool).await.unwrap(), ["203.0.113.7"]);
    assert!(delete_ended(&pool).await.unwrap().is_empty());
    let left: Vec<String> = sqlx::query_scalar("SELECT address FROM bans")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(left, ["203.0.113.8"]);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn members_cannot_ban(pool: PgPool) {
    let (_, hub) = hub(&pool);
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, username, password_hash, role) VALUES ($1, 'bob', 'x', 'member')",
    )
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    let token = auth::create_session(&pool, id, None).await.unwrap();
    let body = json!({ "address": "203.0.113.7", "minutes": 60 });
    let (status, _) = call(
        &hub,
        "POST",
        "/api/bans",
        &token,
        Some("198.51.100.20"),
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call(
        &hub,
        "GET",
        "/api/bans",
        &token,
        Some("198.51.100.20"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

/// `count` attempts of `address` on the hub, `minutes_ago`.
async fn attempts(pool: &PgPool, address: &str, count: i32, minutes_ago: i32) {
    sqlx::query(
        "INSERT INTO attack_events (server_id, at, kind, address, count) \
             VALUES (NULL, now() - make_interval(mins => $1), 'hub_sign_in', $2, $3)",
    )
    .bind(minutes_ago)
    .bind(address)
    .bind(count)
    .execute(pool)
    .await
    .unwrap();
}

fn banned(found: &[Banned]) -> Vec<(&str, i64)> {
    found
        .iter()
        .map(|b| (b.address.as_str(), b.attempts))
        .collect()
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn the_rule_bans_past_its_attempts_within_its_window(pool: PgPool) {
    let (state, hub) = hub(&pool);
    let me = "198.51.100.20";
    let token = admin(&pool, Some(me)).await;
    // The default: 10 attempts in 10 minutes, banned 24 hours.
    let (_, overview) = call(&hub, "GET", "/api/bans", &token, Some(me), None).await;
    assert_eq!(
        overview["rule"],
        json!({ "enabled": true, "attempts": 10, "window_minutes": 10, "ban_minutes": 1440 })
    );

    // One short of the threshold.
    attempts(&pool, "203.0.113.7", 9, 1).await;
    // At the threshold, over two reports.
    attempts(&pool, "203.0.113.8", 4, 8).await;
    attempts(&pool, "203.0.113.8", 6, 1).await;
    // Many, but before the window.
    attempts(&pool, "203.0.113.9", 50, 11).await;
    // Half in the window, half before it.
    attempts(&pool, "2001:db8::9", 6, 12).await;
    attempts(&pool, "2001:db8::9", 6, 2).await;
    let found = ban_automatically(&state).await.unwrap();
    assert_eq!(banned(&found), [("203.0.113.8", 10)]);
    let (_, overview) = call(&hub, "GET", "/api/bans", &token, Some(me), None).await;
    let ban = &overview["bans"][0];
    assert_eq!(ban["address"], "203.0.113.8");
    assert_eq!(ban["automatic"], true);
    assert_eq!(ban["by"], Value::Null);
    let since: Timestamp = ban["since"].as_str().unwrap().parse().unwrap();
    let until: Timestamp = ban["until"].as_str().unwrap().parse().unwrap();
    assert_eq!((until - since).whole_minutes(), 24 * 60);
    // Journaled with no account, as automatic.
    let (user, details): (Option<Uuid>, Value) =
        sqlx::query_as("SELECT user_id, details FROM activity WHERE kind = 'address_banned'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(user, None);
    assert_eq!(details["address"], "203.0.113.8");
    assert_eq!(details["automatic"], "true");
    assert_eq!(details["attempts"], "10");

    // Banned already: not again.
    assert!(ban_automatically(&state).await.unwrap().is_empty());
    // One more attempt reaches the threshold.
    attempts(&pool, "203.0.113.7", 1, 0).await;
    let found = ban_automatically(&state).await.unwrap();
    assert_eq!(banned(&found), [("203.0.113.7", 10)]);

    // Lifted by an account: the attempts it was banned for don't count.
    let (status, _) = call(
        &hub,
        "DELETE",
        "/api/bans/203.0.113.8",
        &token,
        Some(me),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(ban_automatically(&state).await.unwrap().is_empty());
    assert_eq!(addresses(&pool).await.unwrap(), ["203.0.113.7"]);
    // New attempts do.
    sqlx::query("UPDATE auto_ban_since SET since = since - interval '1 second'")
        .execute(&pool)
        .await
        .unwrap();
    attempts(&pool, "203.0.113.8", 10, 0).await;
    let found = ban_automatically(&state).await.unwrap();
    assert_eq!(banned(&found), [("203.0.113.8", 10)]);

    // An account's ban keeps its end and its author.
    let manual = json!({ "address": "198.51.100.9", "minutes": 60 });
    let (status, _) = call(&hub, "POST", "/api/bans", &token, Some(me), Some(manual)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    attempts(&pool, "198.51.100.9", 30, 0).await;
    assert!(ban_automatically(&state).await.unwrap().is_empty());
    let (automatic, by): (bool, Option<Uuid>) =
        sqlx::query_as("SELECT automatic, banned_by FROM bans WHERE address = '198.51.100.9'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!automatic && by.is_some());

    // Turned off: nothing more.
    let off = json!({ "enabled": false, "attempts": 3, "window_minutes": 60, "ban_minutes": 60 });
    let (status, rule) = call(
        &hub,
        "PUT",
        "/api/bans/rule",
        &token,
        Some(me),
        Some(off.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rule, off);
    attempts(&pool, "198.51.100.10", 5, 30).await;
    assert!(ban_automatically(&state).await.unwrap().is_empty());
    // On again, with its own threshold, window and duration.
    let on = json!({ "enabled": true, "attempts": 3, "window_minutes": 60, "ban_minutes": 60 });
    call(&hub, "PUT", "/api/bans/rule", &token, Some(me), Some(on)).await;
    // Every address past it within the hour, the most attempts first.
    let found = ban_automatically(&state).await.unwrap();
    assert_eq!(
        banned(&found),
        [
            ("203.0.113.9", 50),
            ("2001:db8::9", 12),
            ("198.51.100.10", 5)
        ]
    );
    // The ban ends by the database's clock: measure it with that clock,
    // which may run ahead of this process's.
    let db_now: Timestamp = sqlx::query_scalar("SELECT now()")
        .fetch_one(&pool)
        .await
        .unwrap();
    let left = found[0].until - db_now;
    assert!(left > time::Duration::minutes(59) && left <= time::Duration::minutes(60));

    // Out of bounds: refused, the rule unchanged.
    let wrong = json!({ "enabled": true, "attempts": 0, "window_minutes": 60, "ban_minutes": 60 });
    let (status, error) = call(&hub, "PUT", "/api/bans/rule", &token, Some(me), Some(wrong)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(error["error"], "invalid_ban_rule");
    assert_eq!(super::rule(&pool).await.unwrap().attempts, 3);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn the_rule_never_bans_protected_addresses(pool: PgPool) {
    let vpn = Arc::new(Vpn::for_tests(true));
    vpn.set_endpoints_for_tests(&[(Ipv4Addr::new(10, 73, 0, 2), "198.51.100.60")]);
    let state = AppState::new(pool.clone(), false)
        .with_public_url(Some(Url::parse("https://198.51.100.50").unwrap()))
        .with_vpn(Some(vpn));
    let hub = axum::Router::new()
        .nest("/api", api::router(state.clone()))
        .with_state(state.clone());
    let me = "198.51.100.20";
    let token = admin(&pool, Some(me)).await;
    // Another account signed in from an IPv6 /64.
    admin(&pool, Some("2001:db8:aa:bb::1")).await;
    let (status, _) = call(
        &hub,
        "PUT",
        "/api/bans/allowlist",
        &token,
        Some(me),
        Some(json!({ "entries": ["192.0.2.0/24"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    sqlx::query(
        "INSERT INTO servers (id, name, hostname, os, ip, cpu_cores, memory_total, disk_total, \
             agent_version, last_seen) VALUES ($1, 'web-01', 'web-01', 'Linux', '198.51.100.40', \
             1, 1, 1, '0.3.0', now())",
    )
    .bind(Uuid::new_v4())
    .execute(&pool)
    .await
    .unwrap();
    let cloudflare = cdn::trusted_proxies()
        .iter()
        .find_map(|r| Net::parse(r).filter(|n| n.addr.is_ipv4()))
        .unwrap()
        .addr
        .to_string();

    for address in [
        // Off the internet.
        "10.0.0.5",
        "172.18.0.1",
        "fe80::1",
        // A session's address, and its /64.
        me,
        "2001:db8:aa:bb::99",
        // The allowlist.
        "192.0.2.9",
        // A server, and the hub's own public address.
        "198.51.100.40",
        "198.51.100.50",
        // Where a peer's tunnel comes from.
        "198.51.100.60",
        cloudflare.as_str(),
    ] {
        attempts(&pool, address, 100, 1).await;
    }
    attempts(&pool, "203.0.113.7", 10, 1).await;
    let found = ban_automatically(&state).await.unwrap();
    assert_eq!(banned(&found), [("203.0.113.7", 10)]);
    assert_eq!(addresses(&pool).await.unwrap(), ["203.0.113.7"]);
    // Spared again on the next pass.
    assert!(ban_automatically(&state).await.unwrap().is_empty());
}
