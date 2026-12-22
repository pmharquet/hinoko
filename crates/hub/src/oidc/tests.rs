//! The provider end to end, through the hub's router. These tests need
//! Postgres: see `accounts/me.rs`.

use axum::{
    Router,
    body::Body,
    http::{HeaderMap, Request, StatusCode, header},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use hinoko_protocol::Timestamp;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tower::ServiceExt;
use url::Url;
use uuid::Uuid;

use super::keys;
use crate::{accounts::auth, api, state::AppState};

const ISSUER: &str = "https://hinoko.example.com";
const REDIRECT: &str = "https://app.example.com/callback";
const SIGNED_OUT: &str = "https://app.example.com/bye";

fn state(pool: &PgPool, public_url: Option<&str>) -> AppState {
    AppState::new(pool.clone(), false).with_public_url(public_url.map(|u| Url::parse(u).unwrap()))
}

/// A member given `projects`, and a session cookie of theirs.
async fn member(pool: &PgPool, username: &str, projects: &[Uuid]) -> (Uuid, String) {
    let (id, cookie) = signed_in(pool, username).await;
    sqlx::query("UPDATE users SET role = 'member' WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .unwrap();
    for project in projects {
        sqlx::query("INSERT INTO user_projects (user_id, project_id) VALUES ($1, $2)")
            .bind(id)
            .bind(project)
            .execute(pool)
            .await
            .unwrap();
    }
    (id, cookie)
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_member_who_loses_an_app_is_signed_out_of_it(pool: PgPool) {
    let hub = hub(&pool);
    let (_, cookie) = signed_in(&pool, "alice").await;
    let (chat, wiki) = (project(&pool, "chat").await, project(&pool, "wiki").await);
    let (uri, mut rx) = logout_receiver().await;
    let app = create_app(
        &hub,
        &cookie,
        json!({ "project_id": chat, "backchannel_logout_uri": uri }),
    )
    .await;
    let (_, bob_cookie) = member(&pool, "bob", &[chat]).await;
    let (_, carol_cookie) = member(&pool, "carol", &[chat, wiki]).await;
    // Each signs in to the app: its access token and the sid of its ID token.
    let mut held = Vec::new();
    for account in [&cookie, &bob_cookie, &carol_cookie] {
        let code = code_for(&hub, account, &app.0, &[]).await;
        let tokens = exchange(&hub, &app.0, app.1.as_deref(), &code, None)
            .await
            .json();
        let id = keys::verify(&pool, tokens["id_token"].as_str().unwrap())
            .await
            .unwrap()
            .unwrap();
        held.push((
            tokens["access_token"].as_str().unwrap().to_owned(),
            id["sid"].clone(),
        ));
    }
    let [admin, bob, carol] = &held[..] else {
        unreachable!()
    };
    let moved = |project: Value| {
        json!({
            "name": "Grafana", "redirect_uris": [REDIRECT], "post_logout_redirect_uris": [SIGNED_OUT],
            "refresh_tokens": false, "backchannel_logout_uri": uri, "project_id": project,
            "enabled": true,
        })
    };

    // Saved without moving: nobody is signed out.
    let path = format!("/api/oidc/apps/{}", app.0);
    let res = send(&hub, api("PUT", &path, &cookie, Some(moved(json!(chat))))).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text);
    nothing_more(&mut rx).await;

    // Moved to a project bob does not have: bob is signed out of the app.
    let res = send(&hub, api("PUT", &path, &cookie, Some(moved(json!(wiki))))).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text);
    let (_, claims) = next_logout_token(&pool, &mut rx).await;
    assert_eq!(claims["sid"], bob.1);
    nothing_more(&mut rx).await;
    assert_eq!(
        userinfo(&hub, &bob.0).await.status,
        StatusCode::UNAUTHORIZED
    );
    for (token, _) in [admin, carol] {
        assert_eq!(userinfo(&hub, token).await.status, StatusCode::OK);
    }

    // Its project removed, the app is for administrators only.
    let res = send(
        &hub,
        api("DELETE", &format!("/api/projects/{wiki}"), &cookie, None),
    )
    .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text);
    let (_, claims) = next_logout_token(&pool, &mut rx).await;
    assert_eq!(claims["sid"], carol.1);
    nothing_more(&mut rx).await;
    assert_eq!(
        userinfo(&hub, &carol.0).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(userinfo(&hub, &admin.0).await.status, StatusCode::OK);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn userinfo_refuses_a_member_without_the_project(pool: PgPool) {
    let hub = hub(&pool);
    let (_, cookie) = signed_in(&pool, "alice").await;
    let chat = project(&pool, "chat").await;
    let app = create_app(&hub, &cookie, json!({ "project_id": chat })).await;
    let (bob, bob_cookie) = member(&pool, "bob", &[chat]).await;
    let code = code_for(&hub, &bob_cookie, &app.0, &[]).await;
    let tokens = exchange(&hub, &app.0, app.1.as_deref(), &code, None)
        .await
        .json();
    let access = tokens["access_token"].as_str().unwrap();
    assert_eq!(userinfo(&hub, access).await.status, StatusCode::OK);

    // The project taken away behind the hub's back: its grant still exists.
    sqlx::query("DELETE FROM user_projects WHERE user_id = $1")
        .bind(bob)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        userinfo(&hub, access).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_member_s_address_is_not_sent_as_verified(pool: PgPool) {
    let hub = hub(&pool);
    let (_, cookie) = signed_in(&pool, "alice").await;
    let chat = project(&pool, "chat").await;
    let app = create_app(&hub, &cookie, json!({ "project_id": chat })).await;
    let (bob, bob_cookie) = member(&pool, "bob", &[chat]).await;
    let res = set_email(&hub, &bob_cookie, json!("carol@example.com")).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text);

    let code = code_for(&hub, &bob_cookie, &app.0, &[]).await;
    let tokens = exchange(&hub, &app.0, app.1.as_deref(), &code, None)
        .await
        .json();
    let claims = keys::verify(&pool, tokens["id_token"].as_str().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(claims["email"], "carol@example.com");
    assert_eq!(claims["email_verified"], false);
    let access = tokens["access_token"].as_str().unwrap();
    let info = userinfo(&hub, access).await.json();
    assert_eq!(info["email"], "carol@example.com");
    assert_eq!(info["email_verified"], false);

    // The role is read on every answer: made an administrator, verified.
    sqlx::query("UPDATE users SET role = 'admin' WHERE id = $1")
        .bind(bob)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(userinfo(&hub, access).await.json()["email_verified"], true);
}

/// The hub as `main` assembles it, without the web UI.
fn hub_with(state: AppState) -> Router {
    Router::new()
        .nest("/api", api::router(state.clone()))
        .merge(super::router(&state))
        .with_state(state)
}

fn hub(pool: &PgPool) -> Router {
    hub_with(state(pool, Some(ISSUER)))
}

async fn create_user(pool: &PgPool, username: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, username, password_hash, role) VALUES ($1, $2, 'x', 'admin')",
    )
    .bind(id)
    .bind(username)
    .execute(pool)
    .await
    .unwrap();
    id
}

/// A user and a session cookie of theirs.
async fn signed_in(pool: &PgPool, username: &str) -> (Uuid, String) {
    let user = create_user(pool, username).await;
    let token = auth::create_session(pool, user, Some("Firefox · Linux".into()))
        .await
        .unwrap();
    (user, token)
}

struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    text: String,
}

impl Answer {
    fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap_or(Value::Null)
    }

    fn location(&self) -> Url {
        let location = self.headers[header::LOCATION].to_str().unwrap();
        Url::parse(ISSUER).unwrap().join(location).unwrap()
    }
}

async fn send(hub: &Router, req: Request<Body>) -> Answer {
    let res = hub.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    Answer {
        status,
        headers,
        text: String::from_utf8_lossy(&bytes).into_owned(),
    }
}

fn get(uri: &str, cookie: Option<&str>) -> Request<Body> {
    let mut req = Request::builder().uri(uri);
    if let Some(token) = cookie {
        req = req.header(header::COOKIE, format!("{}={token}", auth::COOKIE_NAME));
    }
    req.body(Body::empty()).unwrap()
}

fn api(method: &str, uri: &str, cookie: &str, body: Option<Value>) -> Request<Body> {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::COOKIE, format!("{}={cookie}", auth::COOKIE_NAME))
        .header(header::CONTENT_TYPE, "application/json");
    req.body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap()
}

/// A form POST, with HTTP Basic credentials when given.
fn post_form(uri: &str, pairs: &[(&str, &str)], basic: Option<(&str, &str)>) -> Request<Body> {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();
    let mut req = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some((id, secret)) = basic {
        req = req.header(
            header::AUTHORIZATION,
            format!("Basic {}", STANDARD.encode(format!("{id}:{secret}"))),
        );
    }
    req.body(Body::from(body)).unwrap()
}

/// Registers an app; its client id and secret (none for a public app).
async fn create_app(hub: &Router, cookie: &str, extra: Value) -> (String, Option<String>) {
    let mut body = json!({
        "name": "Grafana",
        "public": false,
        "redirect_uris": [REDIRECT],
        "post_logout_redirect_uris": [SIGNED_OUT],
    });
    body.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    let res = send(hub, api("POST", "/api/oidc/apps", cookie, Some(body))).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text);
    let created = res.json();
    (
        created["app"]["id"].as_str().unwrap().to_owned(),
        created["client_secret"].as_str().map(str::to_owned),
    )
}

/// A PKCE verifier and its S256 challenge.
fn pkce() -> (String, String) {
    let verifier = URL_SAFE_NO_PAD.encode(Uuid::new_v4().as_bytes()) + "-verifier-long-enough-xx";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

fn authorize_uri(client_id: &str, extra: &[(&str, &str)]) -> String {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query.extend_pairs([
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", REDIRECT),
        ("state", "the state"),
        ("nonce", "the nonce"),
    ]);
    // The scope can be replaced, not sent twice.
    if !extra.iter().any(|(k, _)| *k == "scope") {
        query.append_pair("scope", "openid profile email");
    }
    query.extend_pairs(extra);
    format!("/oidc/authorize?{}", query.finish())
}

fn param(url: &Url, name: &str) -> Option<String> {
    url.query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

/// Signs `cookie`'s account in to the app: the code it gets.
async fn code_for(hub: &Router, cookie: &str, client_id: &str, extra: &[(&str, &str)]) -> String {
    let res = send(hub, get(&authorize_uri(client_id, extra), Some(cookie))).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.text);
    let back = res.location();
    assert!(back.as_str().starts_with(REDIRECT), "{back}");
    assert_eq!(param(&back, "state").as_deref(), Some("the state"));
    assert_eq!(param(&back, "iss").as_deref(), Some(ISSUER));
    param(&back, "code").expect("a code")
}

async fn exchange(
    hub: &Router,
    client_id: &str,
    secret: Option<&str>,
    code: &str,
    verifier: Option<&str>,
) -> Answer {
    let mut pairs = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", REDIRECT),
        ("client_id", client_id),
    ];
    if let Some(verifier) = verifier {
        pairs.push(("code_verifier", verifier));
    }
    let basic = secret.map(|s| (client_id, s));
    send(hub, post_form("/oidc/token", &pairs, basic)).await
}

async fn userinfo(hub: &Router, access_token: &str) -> Answer {
    let req = Request::builder()
        .uri("/oidc/userinfo")
        .header(header::AUTHORIZATION, format!("Bearer {access_token}"))
        .body(Body::empty())
        .unwrap();
    send(hub, req).await
}

async fn activity(pool: &PgPool) -> Vec<(String, Value)> {
    sqlx::query_as("SELECT kind, details FROM activity ORDER BY id")
        .fetch_all(pool)
        .await
        .unwrap()
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn the_provider_is_off_without_a_public_url(pool: PgPool) {
    let off = hub_with(state(&pool, None));
    for uri in [
        "/.well-known/openid-configuration",
        "/oidc/jwks",
        "/oidc/authorize?client_id=x",
    ] {
        assert_eq!(
            send(&off, get(uri, None)).await.status,
            StatusCode::NOT_FOUND,
            "{uri}"
        );
    }
    let (_, cookie) = signed_in(&pool, "alice").await;
    let apps = send(&off, api("GET", "/api/oidc/apps", &cookie, None)).await;
    assert_eq!(apps.json(), json!({ "issuer": null, "apps": [] }));
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn publishes_its_configuration_and_keys(pool: PgPool) {
    let hub = hub(&pool);
    let res = send(&hub, get("/.well-known/openid-configuration", None)).await;
    assert_eq!(res.status, StatusCode::OK);
    let doc = res.json();
    assert_eq!(doc["issuer"], ISSUER);
    assert_eq!(
        doc["authorization_endpoint"],
        format!("{ISSUER}/oidc/authorize")
    );
    assert_eq!(doc["jwks_uri"], format!("{ISSUER}/oidc/jwks"));
    assert_eq!(doc["code_challenge_methods_supported"], json!(["S256"]));

    let jwks = send(&hub, get("/oidc/jwks", None)).await.json();
    let keys = jwks["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0]["kty"], "RSA");
    assert_eq!(keys[0]["alg"], "RS256");
    assert_eq!(keys[0]["e"], "AQAB");
    assert_eq!(
        URL_SAFE_NO_PAD
            .decode(keys[0]["n"].as_str().unwrap())
            .unwrap()
            .len(),
        256
    );

    // Browsers may read them from an app's page; not the authorize endpoint.
    let preflight = Request::builder()
        .method("OPTIONS")
        .uri("/oidc/token")
        .header(header::ORIGIN, "https://app.example.com")
        .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
        .body(Body::empty())
        .unwrap();
    let res = send(&hub, preflight).await;
    assert_eq!(res.headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
    let req = Request::builder()
        .uri("/oidc/authorize")
        .header(header::ORIGIN, "https://app.example.com")
        .body(Body::empty())
        .unwrap();
    let res = send(&hub, req).await;
    assert!(
        !res.headers
            .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
    );
}

/// Sets an account's email address through its profile.
async fn set_email(hub: &Router, cookie: &str, email: Value) -> Answer {
    send(
        hub,
        api("PATCH", "/api/me", cookie, Some(json!({ "email": email }))),
    )
    .await
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn sends_the_email_with_the_email_scope(pool: PgPool) {
    let hub = hub(&pool);
    let (_, cookie) = signed_in(&pool, "alice").await;
    let (_, bob_cookie) = signed_in(&pool, "bob").await;
    let (client_id, _) = create_app(&hub, &cookie, json!({ "public": true })).await;
    let (verifier, challenge) = pkce();
    let pkce_params = [
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ];
    let discovery = send(&hub, get("/.well-known/openid-configuration", None)).await;
    let supported = discovery.json()["claims_supported"].clone();
    assert!(supported.as_array().unwrap().contains(&json!("email")));
    assert!(
        supported
            .as_array()
            .unwrap()
            .contains(&json!("email_verified"))
    );

    // Without an address, the scope gives nothing.
    let code = code_for(&hub, &cookie, &client_id, &pkce_params).await;
    let tokens = exchange(&hub, &client_id, None, &code, Some(&verifier))
        .await
        .json();
    let claims = keys::verify(&pool, tokens["id_token"].as_str().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(claims.get("email").is_none() && claims.get("email_verified").is_none());
    let info = userinfo(&hub, tokens["access_token"].as_str().unwrap()).await;
    assert!(info.json().get("email").is_none());

    // The address is stored in lowercase, and unique whatever the case.
    let res = set_email(&hub, &cookie, json!("  Alice@Example.COM ")).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text);
    assert_eq!(res.json()["email"], "alice@example.com");
    let res = set_email(&hub, &bob_cookie, json!("ALICE@example.com")).await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    for bad in ["alice", "a@b@c", "@example.com", "alice@", "a b@c.d"] {
        let res = set_email(&hub, &bob_cookie, json!(bad)).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{bad}");
    }
    let too_long = format!("{}@example.com", "a".repeat(250));
    let res = set_email(&hub, &bob_cookie, json!(too_long)).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);

    // Now both the ID token and userinfo carry it, with the scope only.
    let (verifier, challenge) = pkce();
    let pkce_params = [
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ];
    let code = code_for(&hub, &cookie, &client_id, &pkce_params).await;
    let tokens = exchange(&hub, &client_id, None, &code, Some(&verifier))
        .await
        .json();
    let claims = keys::verify(&pool, tokens["id_token"].as_str().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(claims["email"], "alice@example.com");
    assert_eq!(claims["email_verified"], true);
    let info = userinfo(&hub, tokens["access_token"].as_str().unwrap()).await;
    assert_eq!(info.json()["email"], "alice@example.com");
    assert_eq!(info.json()["email_verified"], true);

    let (verifier, challenge) = pkce();
    let code = code_for(
        &hub,
        &cookie,
        &client_id,
        &[
            ("scope", "openid profile"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ],
    )
    .await;
    let tokens = exchange(&hub, &client_id, None, &code, Some(&verifier))
        .await
        .json();
    let info = userinfo(&hub, tokens["access_token"].as_str().unwrap()).await;
    assert!(
        info.json().get("email").is_none(),
        "email was not asked for"
    );

    // Removing it, with `null` or an empty text.
    let res = set_email(&hub, &cookie, Value::Null).await;
    assert_eq!(res.json()["email"], Value::Null);
    assert_eq!(
        set_email(&hub, &bob_cookie, json!("alice@example.com"))
            .await
            .status,
        StatusCode::OK
    );
    let res = set_email(&hub, &bob_cookie, json!("")).await;
    assert_eq!(res.json()["email"], Value::Null);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn signs_a_public_app_in_with_pkce(pool: PgPool) {
    let hub = hub(&pool);
    let (alice, cookie) = signed_in(&pool, "alice").await;
    let (client_id, secret) = create_app(&hub, &cookie, json!({ "public": true })).await;
    assert_eq!(secret, None);
    let (verifier, challenge) = pkce();
    let pkce_params = [
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ];

    let code = code_for(&hub, &cookie, &client_id, &pkce_params).await;
    let res = exchange(&hub, &client_id, None, &code, Some(&verifier)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text);
    assert_eq!(res.headers[header::CACHE_CONTROL], "no-store");
    let tokens = res.json();
    assert_eq!(tokens["token_type"], "Bearer");
    assert!(tokens.get("refresh_token").is_none(), "not asked for");
    let access = tokens["access_token"].as_str().unwrap();

    let claims = keys::verify(&pool, tokens["id_token"].as_str().unwrap())
        .await
        .unwrap()
        .expect("signed by the hub");
    assert_eq!(claims["iss"], ISSUER);
    assert_eq!(claims["aud"], client_id);
    assert_eq!(claims["sub"], alice.to_string());
    assert_eq!(claims["nonce"], "the nonce");
    assert_eq!(claims["preferred_username"], "alice");
    assert_eq!(claims["name"], "alice");
    assert!(claims["auth_time"].as_i64().unwrap() <= claims["iat"].as_i64().unwrap());
    let at_hash = URL_SAFE_NO_PAD.encode(&Sha256::digest(access.as_bytes())[..16]);
    assert_eq!(claims["at_hash"], at_hash);

    let info = userinfo(&hub, access).await;
    assert_eq!(info.status, StatusCode::OK);
    assert_eq!(
        info.json(),
        json!({ "sub": alice.to_string(), "preferred_username": "alice", "name": "alice" })
    );

    // Single use: a second exchange fails and revokes what the first gave.
    let again = exchange(&hub, &client_id, None, &code, Some(&verifier)).await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST);
    assert_eq!(again.json()["error"], "invalid_grant");
    assert_eq!(
        userinfo(&hub, access).await.status,
        StatusCode::UNAUTHORIZED
    );

    // Signing in again in the same session is not a new sign-in.
    let code = code_for(&hub, &cookie, &client_id, &pkce_params).await;
    let res = exchange(&hub, &client_id, None, &code, Some(&verifier)).await;
    assert_eq!(res.status, StatusCode::OK);
    let code = code_for(&hub, &cookie, &client_id, &pkce_params).await;
    assert_eq!(
        exchange(&hub, &client_id, None, &code, Some(&verifier))
            .await
            .status,
        StatusCode::OK
    );
    let journal = activity(&pool).await;
    let sign_ins: Vec<_> = journal
        .iter()
        .filter(|(k, _)| k == "app_signed_in")
        .collect();
    assert_eq!(sign_ins.len(), 2, "{journal:?}");
    assert_eq!(sign_ins[0].1, json!({ "app": "Grafana" }));

    // A wrong verifier, or none, gets nothing.
    let code = code_for(&hub, &cookie, &client_id, &pkce_params).await;
    let (other_verifier, _) = pkce();
    let res = exchange(&hub, &client_id, None, &code, Some(&other_verifier)).await;
    assert_eq!(res.json()["error"], "invalid_grant");
    let code = code_for(&hub, &cookie, &client_id, &pkce_params).await;
    let res = exchange(&hub, &client_id, None, &code, None).await;
    assert_eq!(res.json()["error"], "invalid_grant");
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn refuses_bad_authorization_requests(pool: PgPool) {
    let hub = hub(&pool);
    let (_, cookie) = signed_in(&pool, "alice").await;
    let (public, _) = create_app(&hub, &cookie, json!({ "public": true })).await;
    let (confidential, _) = create_app(&hub, &cookie, json!({})).await;

    // Not sent back to an app that is unknown or to an address it did not register.
    let res = send(
        &hub,
        get(
            &authorize_uri(&Uuid::new_v4().to_string(), &[]),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(
        (res.status, res.text.as_str()),
        (StatusCode::BAD_REQUEST, "invalid_client")
    );
    assert!(!res.headers.contains_key(header::LOCATION));
    let uri = authorize_uri(&confidential, &[]).replace("callback", "callback2");
    let res = send(&hub, get(&uri, Some(&cookie))).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    assert!(!res.headers.contains_key(header::LOCATION));

    let error = |client: &str, extra: &[(&str, &str)]| {
        let uri = authorize_uri(client, extra);
        let hub = hub.clone();
        let cookie = cookie.clone();
        async move {
            let res = send(&hub, get(&uri, Some(&cookie))).await;
            assert_eq!(res.status, StatusCode::SEE_OTHER, "{uri}");
            let back = res.location();
            assert_eq!(param(&back, "code"), None, "{uri}");
            assert_eq!(param(&back, "state").as_deref(), Some("the state"));
            param(&back, "error").unwrap()
        }
    };
    let (_, challenge) = pkce();
    let s256 = [
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ];
    assert_eq!(
        error(&public, &[]).await,
        "invalid_request",
        "PKCE required"
    );
    let plain = [
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "plain"),
    ];
    assert_eq!(error(&confidential, &plain).await, "invalid_request");
    let no_method = [("code_challenge", challenge.as_str())];
    assert_eq!(error(&confidential, &no_method).await, "invalid_request");
    // A repeated parameter: which one counts is unclear.
    let uri = authorize_uri(&confidential, &[("response_type", "token")]);
    let res = send(&hub, get(&uri, Some(&cookie))).await;
    assert_eq!(
        (res.status, res.text.as_str()),
        (StatusCode::BAD_REQUEST, "invalid_request")
    );
    let uri =
        authorize_uri(&confidential, &[]).replace("response_type=code", "response_type=token");
    let res = send(&hub, get(&uri, Some(&cookie))).await;
    assert_eq!(
        param(&res.location(), "error").as_deref(),
        Some("unsupported_response_type")
    );
    let uri = authorize_uri(&confidential, &[]).replace("scope=openid+", "scope=");
    let res = send(&hub, get(&uri, Some(&cookie))).await;
    assert_eq!(
        param(&res.location(), "error").as_deref(),
        Some("invalid_scope")
    );
    assert_eq!(
        error(&confidential, &[("request", "x")]).await,
        "request_not_supported"
    );

    // A disabled app signs nobody in.
    let update = json!({
        "name": "Grafana", "redirect_uris": [REDIRECT], "post_logout_redirect_uris": [],
        "refresh_tokens": false, "project_id": null, "enabled": false,
    });
    let uri = format!("/api/oidc/apps/{public}");
    assert_eq!(
        send(&hub, api("PUT", &uri, &cookie, Some(update)))
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(error(&public, &s256).await, "unauthorized_client");
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn sends_anonymous_browsers_to_the_sign_in_page(pool: PgPool) {
    let hub = hub(&pool);
    let (_, cookie) = signed_in(&pool, "alice").await;
    let (client_id, _) = create_app(&hub, &cookie, json!({})).await;
    let uri = authorize_uri(&client_id, &[]);

    let res = send(&hub, get(&uri, None)).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER);
    let sign_in = res.location();
    assert_eq!(sign_in.path(), "/");
    let next = param(&sign_in, "next").unwrap();
    assert!(next.starts_with("/oidc/authorize?"), "{next}");
    // Coming back there asks the same.
    let back = Url::parse(ISSUER).unwrap().join(&next).unwrap();
    let mut asked: Vec<_> = back.query_pairs().collect();
    let sent_url = Url::parse(&format!("{ISSUER}{uri}")).unwrap();
    let mut sent: Vec<_> = sent_url.query_pairs().collect();
    asked.sort();
    sent.sort();
    assert_eq!(asked, sent);

    // From another site the cookie stays behind (SameSite=Strict): a page of
    // the hub asks again from the hub's own origin.
    let req = Request::builder()
        .uri(&uri)
        .header("sec-fetch-site", "cross-site")
        .body(Body::empty())
        .unwrap();
    let res = send(&hub, req).await;
    assert_eq!(res.status, StatusCode::OK);
    assert!(
        res.headers[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
    assert!(
        res.text.contains("location.replace(\"/oidc/authorize?"),
        "{}",
        res.text
    );
    assert!(!res.text.contains("hinoko"));
    // The inline script is allowed by its hash alone.
    let csp = res.headers[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap();
    let script = res
        .text
        .split("<script>")
        .nth(1)
        .and_then(|rest| rest.split("</script>").next())
        .unwrap();
    assert!(
        csp.contains(&crate::http::headers::csp_for_inline_script(script)),
        "{csp}"
    );
    assert!(csp.contains("frame-ancestors 'none'"));

    let res = send(
        &hub,
        get(&authorize_uri(&client_id, &[("prompt", "none")]), None),
    )
    .await;
    assert_eq!(
        param(&res.location(), "error").as_deref(),
        Some("login_required")
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_confidential_app_proves_itself_with_its_secret(pool: PgPool) {
    let hub = hub(&pool);
    let (_, cookie) = signed_in(&pool, "alice").await;
    let (client_id, secret) = create_app(&hub, &cookie, json!({})).await;
    let secret = secret.unwrap();
    let stored: Vec<u8> = sqlx::query_scalar("SELECT secret_hash FROM oidc_apps")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, auth::hash_token(&secret), "only the hash is kept");

    // HTTP Basic, without PKCE.
    let code = code_for(&hub, &cookie, &client_id, &[]).await;
    let res = exchange(&hub, &client_id, Some(&secret), &code, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text);
    // In the form.
    let code = code_for(&hub, &cookie, &client_id, &[]).await;
    let pairs = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", REDIRECT),
        ("client_id", client_id.as_str()),
        ("client_secret", secret.as_str()),
    ];
    assert_eq!(
        send(&hub, post_form("/oidc/token", &pairs, None))
            .await
            .status,
        StatusCode::OK
    );

    // A wrong secret or none: 401, and the code is not used up.
    let code = code_for(&hub, &cookie, &client_id, &[]).await;
    let res = exchange(&hub, &client_id, Some("wrong"), &code, None).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    assert_eq!(res.headers[header::WWW_AUTHENTICATE], "Basic");
    assert_eq!(res.json()["error"], "invalid_client");
    let res = exchange(&hub, &client_id, None, &code, None).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    // The redirect URI must be the one the code was given for.
    let pairs = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", "https://app.example.com/other"),
    ];
    let res = send(
        &hub,
        post_form("/oidc/token", &pairs, Some((&client_id, &secret))),
    )
    .await;
    assert_eq!(res.json()["error"], "invalid_grant");

    // A code is bound to its app.
    let (other_id, other_secret) = create_app(&hub, &cookie, json!({ "name": "Other" })).await;
    let code = code_for(&hub, &cookie, &client_id, &[]).await;
    let res = exchange(&hub, &other_id, other_secret.as_deref(), &code, None).await;
    assert_eq!(res.json()["error"], "invalid_grant");

    // An expired code.
    let code = code_for(&hub, &cookie, &client_id, &[]).await;
    sqlx::query("UPDATE oidc_codes SET expires_at = now() - interval '1 second'")
        .execute(&pool)
        .await
        .unwrap();
    let res = exchange(&hub, &client_id, Some(&secret), &code, None).await;
    assert_eq!(res.json()["error"], "invalid_grant");

    // A replaced secret stops working at once.
    let uri = format!("/api/oidc/apps/{client_id}/secret");
    let res = send(&hub, api("POST", &uri, &cookie, None)).await;
    assert_eq!(res.status, StatusCode::OK);
    let new_secret = res.json()["client_secret"].as_str().unwrap().to_owned();
    assert_ne!(new_secret, secret);
    let code = code_for(&hub, &cookie, &client_id, &[]).await;
    let res = exchange(&hub, &client_id, Some(&secret), &code, None).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    let res = exchange(&hub, &client_id, Some(&new_secret), &code, None).await;
    assert_eq!(res.status, StatusCode::OK);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn refresh_tokens_rotate_and_end_with_the_hub_session(pool: PgPool) {
    let hub = hub(&pool);
    let (_, cookie) = signed_in(&pool, "alice").await;
    let (client_id, secret) = create_app(&hub, &cookie, json!({ "refresh_tokens": true })).await;
    let secret = secret.unwrap();
    let code = code_for(&hub, &cookie, &client_id, &[]).await;
    let tokens = exchange(&hub, &client_id, Some(&secret), &code, None)
        .await
        .json();
    let refresh_token = tokens["refresh_token"].as_str().unwrap().to_owned();

    let refresh = |token: String, scope: Option<&'static str>| {
        let hub = hub.clone();
        let (client_id, secret) = (client_id.clone(), secret.clone());
        async move {
            let mut pairs = vec![
                ("grant_type", "refresh_token"),
                ("refresh_token", token.as_str()),
            ];
            if let Some(scope) = scope {
                pairs.push(("scope", scope));
            }
            send(
                &hub,
                post_form("/oidc/token", &pairs, Some((&client_id, &secret))),
            )
            .await
        }
    };
    assert_eq!(
        refresh(refresh_token.clone(), Some("openid profile offline"))
            .await
            .json()["error"],
        "invalid_scope"
    );
    let res = refresh(refresh_token.clone(), Some("openid")).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text);
    let renewed = res.json();
    assert_eq!(renewed["scope"], "openid");
    let claims = keys::verify(&pool, renewed["id_token"].as_str().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(claims.get("nonce").is_none());
    assert!(
        claims.get("preferred_username").is_none(),
        "profile was left out"
    );
    // Each refresh gives a new refresh token (a used one coming back is
    // `a_reused_refresh_token_revokes_its_grant`).
    let refresh_token = renewed["refresh_token"].as_str().unwrap().to_owned();
    let access = renewed["access_token"].as_str().unwrap();
    assert_eq!(userinfo(&hub, access).await.status, StatusCode::OK);
    let res = refresh(refresh_token, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text);
    let renewed = res.json();
    let refresh_token = renewed["refresh_token"].as_str().unwrap().to_owned();
    let access = renewed["access_token"].as_str().unwrap();
    assert_eq!(userinfo(&hub, access).await.status, StatusCode::OK);

    // Signing out of hinoko revokes them.
    let logout = Request::builder()
        .method("POST")
        .uri("/api/auth/logout")
        .header(header::COOKIE, format!("{}={cookie}", auth::COOKIE_NAME))
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&hub, logout).await.status, StatusCode::NO_CONTENT);
    assert_eq!(
        userinfo(&hub, access).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        refresh(refresh_token, None).await.json()["error"],
        "invalid_grant"
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_reused_refresh_token_revokes_its_grant(pool: PgPool) {
    let hub = hub(&pool);
    let (_, cookie) = signed_in(&pool, "alice").await;
    let (client_id, secret) = create_app(
        &hub,
        &cookie,
        json!({ "name": "wiki", "refresh_tokens": true }),
    )
    .await;
    let secret = secret.unwrap();
    let refresh = |token: String| {
        let hub = hub.clone();
        let (client_id, secret) = (client_id.clone(), secret.clone());
        async move {
            let pairs = [
                ("grant_type", "refresh_token"),
                ("refresh_token", token.as_str()),
            ];
            send(
                &hub,
                post_form("/oidc/token", &pairs, Some((&client_id, &secret))),
            )
            .await
        }
    };
    let code = code_for(&hub, &cookie, &client_id, &[]).await;
    let first = exchange(&hub, &client_id, Some(&secret), &code, None)
        .await
        .json();
    let stolen = first["refresh_token"].as_str().unwrap().to_owned();

    // The app (or the thief) refreshes first and goes on with new tokens.
    let res = refresh(stolen.clone()).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text);
    let renewed = res.json();
    let access = renewed["access_token"].as_str().unwrap();
    assert_eq!(userinfo(&hub, access).await.status, StatusCode::OK);

    // The other copy comes back: refused, and every token of the grant dies.
    let res = refresh(stolen.clone()).await;
    assert_eq!(res.json()["error"], "invalid_grant");
    assert_eq!(
        userinfo(&hub, access).await.status,
        StatusCode::UNAUTHORIZED
    );
    let next = renewed["refresh_token"].as_str().unwrap().to_owned();
    assert_eq!(refresh(next).await.json()["error"], "invalid_grant");
    let grants: i64 = sqlx::query_scalar("SELECT count(*) FROM oidc_grants")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(grants, 0);
    let reused: Vec<Value> = activity(&pool)
        .await
        .into_iter()
        .filter(|(kind, _)| kind == "app_token_reused")
        .map(|(_, details)| details)
        .collect();
    assert_eq!(reused, [json!({ "app": "wiki", "username": "alice" })]);
    // Once more: nothing left to revoke, nothing more in the activity.
    assert_eq!(refresh(stolen).await.json()["error"], "invalid_grant");
    let count = activity(&pool)
        .await
        .iter()
        .filter(|(kind, _)| kind == "app_token_reused")
        .count();
    assert_eq!(count, 1);

    // The hub session stays: the app signs in again.
    let code = code_for(&hub, &cookie, &client_id, &[]).await;
    let again = exchange(&hub, &client_id, Some(&secret), &code, None).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.text);
    let access = again.json()["access_token"].as_str().unwrap().to_owned();
    assert_eq!(userinfo(&hub, &access).await.status, StatusCode::OK);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn manages_apps(pool: PgPool) {
    let hub = hub(&pool);
    let (_, cookie) = signed_in(&pool, "alice").await;
    for (path, method) in [
        ("/api/oidc/apps", "GET"),
        ("/api/security/app-tokens", "GET"),
    ] {
        let res = send(
            &hub,
            Request::builder()
                .method(method)
                .uri(path)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{path}");
    }
    for (wrong, error) in [
        (
            json!({ "name": " ", "redirect_uris": [REDIRECT] }),
            "invalid_app_name",
        ),
        (
            json!({ "name": "x".repeat(65), "redirect_uris": [REDIRECT] }),
            "invalid_app_name",
        ),
        (
            json!({ "name": "App", "redirect_uris": [] }),
            "invalid_redirect_uri",
        ),
        (
            json!({ "name": "App", "redirect_uris": ["javascript:alert(1)"] }),
            "invalid_redirect_uri",
        ),
        (
            json!({ "name": "App", "redirect_uris": ["/callback"] }),
            "invalid_redirect_uri",
        ),
        (
            json!({ "name": "App", "redirect_uris": ["https://app.example.com/#x"] }),
            "invalid_redirect_uri",
        ),
        (
            json!({ "name": "App", "redirect_uris": [REDIRECT], "project_id": Uuid::new_v4() }),
            "unknown_project",
        ),
    ] {
        let mut body = wrong.clone();
        body["public"] = json!(false);
        let res = send(&hub, api("POST", "/api/oidc/apps", &cookie, Some(body))).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{wrong}");
        assert_eq!(res.json()["error"], error, "{wrong}");
    }
    let (id, secret) = create_app(
        &hub,
        &cookie,
        json!({ "name": " Gitea ", "redirect_uris": [REDIRECT, REDIRECT, " "] }),
    )
    .await;
    let secret = secret.unwrap();
    let list = send(&hub, api("GET", "/api/oidc/apps", &cookie, None)).await;
    assert_eq!(list.json()["issuer"], ISSUER);
    let app = &list.json()["apps"][0];
    assert_eq!(app["name"], "Gitea");
    assert_eq!(app["redirect_uris"], json!([REDIRECT]));
    assert_eq!(app["public"], false);
    assert!(!list.text.contains(&secret) && !list.text.contains("hash"));

    let uri = format!("/api/oidc/apps/{id}");
    let update = json!({
        "name": "Gitea", "redirect_uris": [REDIRECT, "http://10.73.0.2:3000/cb"],
        "post_logout_redirect_uris": [], "refresh_tokens": true, "project_id": null, "enabled": false,
    });
    let res = send(&hub, api("PUT", &uri, &cookie, Some(update))).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text);
    assert_eq!(res.json()["enabled"], false);
    assert_eq!(res.json()["redirect_uris"][1], "http://10.73.0.2:3000/cb");
    let res = send(
        &hub,
        api(
            "PUT",
            &format!("/api/oidc/apps/{}", Uuid::new_v4()),
            &cookie,
            Some(json!({
                "name": "x", "redirect_uris": [REDIRECT], "post_logout_redirect_uris": [],
                "refresh_tokens": false, "project_id": null, "enabled": true,
            })),
        ),
    )
    .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);

    let (public, _) = create_app(&hub, &cookie, json!({ "name": "SPA", "public": true })).await;
    let res = send(
        &hub,
        api(
            "POST",
            &format!("/api/oidc/apps/{public}/secret"),
            &cookie,
            None,
        ),
    )
    .await;
    assert_eq!(
        (res.status, res.json()["error"].clone()),
        (StatusCode::BAD_REQUEST, json!("public_app"))
    );

    assert_eq!(
        send(&hub, api("DELETE", &uri, &cookie, None)).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        send(&hub, api("DELETE", &uri, &cookie, None)).await.status,
        StatusCode::NOT_FOUND
    );
    let kinds: Vec<String> = activity(&pool).await.into_iter().map(|(k, _)| k).collect();
    assert_eq!(
        kinds,
        ["app_added", "app_disabled", "app_added", "app_removed"]
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn lists_and_revokes_app_tokens(pool: PgPool) {
    let hub = hub(&pool);
    let (_, cookie) = signed_in(&pool, "alice").await;
    let (_, bob) = signed_in(&pool, "bob").await;
    let (client_id, secret) = create_app(&hub, &cookie, json!({ "refresh_tokens": true })).await;
    let code = code_for(&hub, &bob, &client_id, &[]).await;
    let tokens = exchange(&hub, &client_id, secret.as_deref(), &code, None)
        .await
        .json();

    let list = send(&hub, api("GET", "/api/security/app-tokens", &cookie, None))
        .await
        .json();
    let list = list.as_array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["app_name"], "Grafana");
    assert_eq!(list[0]["username"], "bob");
    assert_eq!(list[0]["device"], "Firefox · Linux");
    assert_eq!(list[0]["refresh"], true);

    let uri = format!(
        "/api/security/app-tokens/{}",
        list[0]["id"].as_str().unwrap()
    );
    assert_eq!(
        send(&hub, api("DELETE", &uri, &cookie, None)).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        send(&hub, api("DELETE", &uri, &cookie, None)).await.status,
        StatusCode::NOT_FOUND
    );
    let access = tokens["access_token"].as_str().unwrap();
    assert_eq!(
        userinfo(&hub, access).await.status,
        StatusCode::UNAUTHORIZED
    );
    let list = send(&hub, api("GET", "/api/security/app-tokens", &cookie, None)).await;
    assert_eq!(list.json(), json!([]));
    let journal = activity(&pool).await;
    assert_eq!(
        journal.last().unwrap(),
        &(
            "app_access_revoked".to_owned(),
            json!({ "app": "Grafana", "username": "bob" })
        )
    );

    // An app gives a token up itself (RFC 7009): its refresh token takes the rest along.
    let code = code_for(&hub, &bob, &client_id, &[]).await;
    let tokens = exchange(&hub, &client_id, secret.as_deref(), &code, None)
        .await
        .json();
    let pairs = [("token", tokens["refresh_token"].as_str().unwrap())];
    let res = send(
        &hub,
        post_form(
            "/oidc/revoke",
            &pairs,
            Some((&client_id, secret.as_deref().unwrap())),
        ),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(
        userinfo(&hub, tokens["access_token"].as_str().unwrap())
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn rotates_keys_and_keeps_the_old_one_for_a_while(pool: PgPool) {
    let first = keys::signing_key(&pool).await.unwrap();
    let token = first.sign(&json!({ "iss": ISSUER })).unwrap();
    assert!(!keys::rotate(&pool, false).await.unwrap(), "not due yet");
    sqlx::query("UPDATE oidc_keys SET created_at = created_at - interval '31 days'")
        .execute(&pool)
        .await
        .unwrap();
    assert!(keys::rotate(&pool, false).await.unwrap());
    let second = keys::signing_key(&pool).await.unwrap();
    assert_ne!(second.kid, first.kid);
    let published = keys::jwks(&pool).await.unwrap();
    let kids: Vec<&str> = published["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["kid"].as_str().unwrap())
        .collect();
    assert_eq!(kids, [second.kid.as_str(), first.kid.as_str()]);
    assert!(keys::verify(&pool, &token).await.unwrap().is_some());
    // A tampered token does not verify.
    let (rest, _) = token.rsplit_once('.').unwrap();
    let forged = format!("{rest}.{}", URL_SAFE_NO_PAD.encode([0u8; 256]));
    assert!(keys::verify(&pool, &forged).await.unwrap().is_none());

    sqlx::query("UPDATE oidc_keys SET retired_at = now() - interval '8 days' WHERE kid = $1")
        .bind(&first.kid)
        .execute(&pool)
        .await
        .unwrap();
    keys::rotate(&pool, false).await.unwrap();
    assert!(
        keys::verify(&pool, &token).await.unwrap().is_none(),
        "gone from the JWKS"
    );
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn an_app_signs_the_account_out_of_hinoko(pool: PgPool) {
    let hub = hub(&pool);
    let (_, cookie) = signed_in(&pool, "alice").await;
    let (client_id, secret) = create_app(&hub, &cookie, json!({})).await;
    let code = code_for(&hub, &cookie, &client_id, &[]).await;
    let tokens = exchange(&hub, &client_id, secret.as_deref(), &code, None)
        .await
        .json();
    let id_token = tokens["id_token"].as_str().unwrap();

    // Without an ID token nobody is signed out; an unregistered address is not followed.
    let uri = format!(
        "/oidc/logout?client_id={client_id}&post_logout_redirect_uri=https%3A%2F%2Fevil.example"
    );
    let res = send(&hub, get(&uri, None)).await;
    assert_eq!(res.headers[header::LOCATION], "/");
    let res = send(
        &hub,
        get(
            &format!("/oidc/logout?post_logout_redirect_uri={SIGNED_OUT}"),
            None,
        ),
    )
    .await;
    assert_eq!(res.headers[header::LOCATION], "/");
    assert_eq!(
        userinfo(&hub, tokens["access_token"].as_str().unwrap())
            .await
            .status,
        StatusCode::OK
    );

    let uri = format!(
        "/oidc/logout?id_token_hint={id_token}&post_logout_redirect_uri={SIGNED_OUT}&state=s1"
    );
    let res = send(&hub, get(&uri, None)).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER);
    assert_eq!(
        res.headers[header::LOCATION],
        format!("{SIGNED_OUT}?state=s1")
    );
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(sessions, 0);
    assert_eq!(
        userinfo(&hub, tokens["access_token"].as_str().unwrap())
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
}

/// An OpenID Connect client library drives discovery, authorize, token and
/// userinfo, and verifies the ID token itself.
#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn works_with_an_openid_connect_client_library(pool: PgPool) {
    use openidconnect::{
        AuthenticationFlow, AuthorizationCode, ClientId, ClientSecret, CsrfToken, IssuerUrl, Nonce,
        OAuth2TokenResponse, PkceCodeChallenge, RedirectUrl, Scope, TokenResponse,
        core::{CoreClient, CoreProviderMetadata, CoreResponseType, CoreUserInfoClaims},
    };

    let hub = hub(&pool);
    let (alice, cookie) = signed_in(&pool, "alice").await;
    let (client_id, secret) = create_app(&hub, &cookie, json!({})).await;
    // The library's HTTP requests go straight to the hub's router.
    let http = |req: openidconnect::HttpRequest| {
        let hub = hub.clone();
        async move {
            let (parts, body) = req.into_parts();
            let res = hub
                .oneshot(Request::from_parts(parts, Body::from(body)))
                .await
                .unwrap();
            let (parts, body) = res.into_parts();
            let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
            Ok::<_, std::convert::Infallible>(openidconnect::HttpResponse::from_parts(
                parts,
                bytes.to_vec(),
            ))
        }
    };

    let metadata =
        CoreProviderMetadata::discover_async(IssuerUrl::new(ISSUER.into()).unwrap(), &http)
            .await
            .unwrap();
    let client = CoreClient::from_provider_metadata(
        metadata,
        ClientId::new(client_id),
        secret.map(ClientSecret::new),
    )
    .set_redirect_uri(RedirectUrl::new(REDIRECT.into()).unwrap());
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let (url, csrf, nonce) = client
        .authorize_url(
            AuthenticationFlow::<CoreResponseType>::AuthorizationCode,
            CsrfToken::new_random,
            Nonce::new_random,
        )
        .add_scope(Scope::new("profile".into()))
        .set_pkce_challenge(challenge)
        .url();

    // The browser, signed in to hinoko, follows the authorization URL.
    assert!(
        url.as_str()
            .starts_with(&format!("{ISSUER}/oidc/authorize?"))
    );
    let path = format!("{}?{}", url.path(), url.query().unwrap());
    let res = send(&hub, get(&path, Some(&cookie))).await;
    let back = res.location();
    assert_eq!(
        param(&back, "state").as_deref(),
        Some(csrf.secret().as_str())
    );
    let code = param(&back, "code").unwrap();

    let tokens = client
        .exchange_code(AuthorizationCode::new(code))
        .unwrap()
        .set_pkce_verifier(verifier)
        .request_async(&http)
        .await
        .unwrap();
    let id_token = tokens.id_token().expect("an ID token");
    let claims = id_token
        .claims(&client.id_token_verifier(), &nonce)
        .unwrap();
    assert_eq!(claims.subject().as_str(), alice.to_string());
    assert_eq!(claims.preferred_username().unwrap().as_str(), "alice");

    let info: CoreUserInfoClaims = client
        .user_info(
            tokens.access_token().clone(),
            Some(claims.subject().clone()),
        )
        .unwrap()
        .request_async(&http)
        .await
        .unwrap();
    assert_eq!(info.preferred_username().unwrap().as_str(), "alice");
}

// ------------------------------------------------- back-channel logout

use std::time::Duration;

use tokio::sync::mpsc;

use super::logout;

/// An app's back-channel logout endpoint: its URI, and what it receives
/// (the content type and the body of each POST).
async fn logout_receiver() -> (String, mpsc::UnboundedReceiver<(String, String)>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let app = Router::new()
        .route(
            "/logout",
            axum::routing::post(
                |axum::extract::State(tx): axum::extract::State<
                    mpsc::UnboundedSender<(String, String)>,
                >,
                 headers: HeaderMap,
                 body: String| async move {
                    let kind = headers[header::CONTENT_TYPE].to_str().unwrap().to_owned();
                    tx.send((kind, body)).unwrap();
                },
            ),
        )
        .with_state(tx);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!("http://{}/logout", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (uri, rx)
}

/// The claims of the logout token in the next POST, once checked against the JWKS.
async fn next_logout_token(
    pool: &PgPool,
    rx: &mut mpsc::UnboundedReceiver<(String, String)>,
) -> (Value, Value) {
    let (kind, body) = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("a logout token within 5 s")
        .unwrap();
    assert_eq!(kind, "application/x-www-form-urlencoded");
    let pairs: Vec<(String, String)> = url::form_urlencoded::parse(body.as_bytes())
        .into_owned()
        .collect();
    assert_eq!(pairs.len(), 1, "{pairs:?}");
    assert_eq!(pairs[0].0, "logout_token");
    let token = &pairs[0].1;
    let header: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(token.split('.').next().unwrap())
            .unwrap(),
    )
    .unwrap();
    let claims = keys::verify(pool, token)
        .await
        .unwrap()
        .expect("signed with a key of the JWKS");
    (header, claims)
}

/// Nothing else arrives soon.
async fn nothing_more(rx: &mut mpsc::UnboundedReceiver<(String, String)>) {
    let more = tokio::time::timeout(Duration::from_millis(400), rx.recv()).await;
    assert!(more.is_err(), "unexpected logout token: {more:?}");
}

/// Signs `cookie`'s account in to a confidential app; the claims of its ID token.
async fn sign_in_to(
    hub: &Router,
    pool: &PgPool,
    cookie: &str,
    app: &(String, Option<String>),
) -> Value {
    let code = code_for(hub, cookie, &app.0, &[]).await;
    let tokens = exchange(hub, &app.0, app.1.as_deref(), &code, None)
        .await
        .json();
    keys::verify(pool, tokens["id_token"].as_str().unwrap())
        .await
        .unwrap()
        .unwrap()
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn advertises_back_channel_logout(pool: PgPool) {
    let doc = send(&hub(&pool), get("/.well-known/openid-configuration", None))
        .await
        .json();
    assert_eq!(doc["backchannel_logout_supported"], true);
    assert_eq!(doc["backchannel_logout_session_supported"], true);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn validates_and_keeps_the_back_channel_logout_uri(pool: PgPool) {
    let hub = hub(&pool);
    let (_, cookie) = signed_in(&pool, "alice").await;
    for wrong in [
        "ftp://app.example.com/logout",
        "/logout",
        "not a uri",
        "https://app.example.com/logout#x",
        "https://user:pw@app.example.com/logout",
    ] {
        let body = json!({
            "name": "App", "public": false, "redirect_uris": [REDIRECT],
            "backchannel_logout_uri": wrong,
        });
        let res = send(&hub, api("POST", "/api/oidc/apps", &cookie, Some(body))).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{wrong}");
        assert_eq!(
            res.json()["error"],
            "invalid_backchannel_logout_uri",
            "{wrong}"
        );
    }

    // Blank means none; the flag and the address are kept and listed.
    let (blank, _) = create_app(&hub, &cookie, json!({ "backchannel_logout_uri": "  " })).await;
    let (id, _) = create_app(
        &hub,
        &cookie,
        json!({
            "backchannel_logout_uri": " https://app.example.com/logout ",
            "backchannel_logout_session_required": true,
        }),
    )
    .await;
    let listed = send(&hub, api("GET", "/api/oidc/apps", &cookie, None))
        .await
        .json();
    let find = |id: &str| {
        listed["apps"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["id"] == id)
            .unwrap()
            .clone()
    };
    assert_eq!(find(&blank)["backchannel_logout_uri"], Value::Null);
    assert_eq!(find(&blank)["backchannel_logout_session_required"], false);
    assert_eq!(
        find(&id)["backchannel_logout_uri"],
        "https://app.example.com/logout"
    );
    assert_eq!(find(&id)["backchannel_logout_session_required"], true);

    let update = |uri: Value| {
        json!({
            "name": "Grafana", "redirect_uris": [REDIRECT], "post_logout_redirect_uris": [],
            "refresh_tokens": false, "project_id": null, "enabled": true,
            "backchannel_logout_uri": uri,
        })
    };
    let path = format!("/api/oidc/apps/{id}");
    let res = send(
        &hub,
        api("PUT", &path, &cookie, Some(update(json!("mailto:a@b.c")))),
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    assert_eq!(res.json()["error"], "invalid_backchannel_logout_uri");
    let res = send(&hub, api("PUT", &path, &cookie, Some(update(Value::Null)))).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text);
    assert_eq!(res.json()["backchannel_logout_uri"], Value::Null);
    assert_eq!(res.json()["backchannel_logout_session_required"], false);
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_logout_token_verifies_against_the_jwks(pool: PgPool) {
    let hub = hub(&pool);
    let (alice, cookie) = signed_in(&pool, "alice").await;
    let (uri, mut rx) = logout_receiver().await;
    let app = create_app(&hub, &cookie, json!({ "backchannel_logout_uri": uri })).await;
    let id = sign_in_to(&hub, &pool, &cookie, &app).await;

    let ended = send(&hub, api("POST", "/api/auth/logout", &cookie, None)).await;
    assert!(ended.status.is_success(), "{}", ended.text);
    let (header, claims) = next_logout_token(&pool, &mut rx).await;

    let jwks = send(&hub, get("/oidc/jwks", None)).await.json();
    assert_eq!(header["alg"], "RS256");
    assert_eq!(header["typ"], "logout+jwt");
    assert_eq!(header["kid"], jwks["keys"][0]["kid"]);
    assert_eq!(claims["iss"], ISSUER);
    assert_eq!(claims["aud"], app.0);
    assert_eq!(claims["sub"], alice.to_string());
    assert_eq!(claims["sub"], id["sub"]);
    assert_eq!(claims["sid"], id["sid"], "the sid of the ID tokens");
    assert_eq!(
        claims["events"],
        json!({ "http://schemas.openid.net/event/backchannel-logout": {} })
    );
    assert!(claims.get("nonce").is_none());
    assert!(!claims["jti"].as_str().unwrap().is_empty());
    let (iat, exp) = (
        claims["iat"].as_i64().unwrap(),
        claims["exp"].as_i64().unwrap(),
    );
    assert_eq!(exp - iat, 120);
    assert!((Timestamp::now().unix_seconds() - iat).abs() < 30);

    // Any other signature does not verify.
    let key = keys::signing_key(&pool).await.unwrap();
    let token = logout::logout_token(&key, ISSUER, &fake_notice()).unwrap();
    let mut parts: Vec<&str> = token.split('.').collect();
    parts[2] = "AAAA";
    assert!(
        keys::verify(&pool, &parts.join("."))
            .await
            .unwrap()
            .is_none()
    );
}

fn fake_notice() -> logout::Notice {
    logout::Notice::for_test(Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4(), "http://x/")
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn every_way_a_session_ends_tells_the_apps(pool: PgPool) {
    let hub = hub(&pool);
    let (alice, cookie) = signed_in(&pool, "alice").await;
    let (uri, mut rx) = logout_receiver().await;
    let (other_uri, mut other_rx) = logout_receiver().await;
    let told = create_app(&hub, &cookie, json!({ "backchannel_logout_uri": uri })).await;
    let also = create_app(
        &hub,
        &cookie,
        json!({ "backchannel_logout_uri": other_uri }),
    )
    .await;
    // No URI, nothing sent.
    let silent = create_app(&hub, &cookie, json!({})).await;
    let session_of = |token: &str| {
        let hash = auth::hash_token(token);
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, Uuid>("SELECT id FROM sessions WHERE token_hash = $1")
                .bind(hash)
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };

    // Revoking a session from the security page.
    let second = auth::create_session(&pool, alice, None).await.unwrap();
    let id = sign_in_to(&hub, &pool, &second, &told).await;
    sign_in_to(&hub, &pool, &second, &silent).await;
    let res = send(
        &hub,
        api(
            "DELETE",
            &format!("/api/security/sessions/{}", session_of(&second).await),
            &cookie,
            None,
        ),
    )
    .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    let (_, claims) = next_logout_token(&pool, &mut rx).await;
    assert_eq!(
        (&claims["aud"], &claims["sid"]),
        (&json!(told.0), &id["sid"])
    );
    nothing_more(&mut rx).await;
    nothing_more(&mut other_rx).await;

    // Revoking one from the account page, and all the others.
    let third = auth::create_session(&pool, alice, None).await.unwrap();
    sign_in_to(&hub, &pool, &third, &told).await;
    let res = send(
        &hub,
        api(
            "DELETE",
            &format!("/api/me/sessions/{}", session_of(&third).await),
            &cookie,
            None,
        ),
    )
    .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    next_logout_token(&pool, &mut rx).await;
    let fourth = auth::create_session(&pool, alice, None).await.unwrap();
    let id = sign_in_to(&hub, &pool, &fourth, &told).await;
    sign_in_to(&hub, &pool, &fourth, &also).await;
    let res = send(&hub, api("DELETE", "/api/me/sessions", &cookie, None)).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text);
    let (_, claims) = next_logout_token(&pool, &mut rx).await;
    assert_eq!(claims["sid"], id["sid"]);
    next_logout_token(&pool, &mut other_rx).await;

    // An app signing out of hinoko tells the others, and itself.
    let fifth = auth::create_session(&pool, alice, None).await.unwrap();
    let tokens = {
        let code = code_for(&hub, &fifth, &told.0, &[]).await;
        exchange(&hub, &told.0, told.1.as_deref(), &code, None)
            .await
            .json()
    };
    sign_in_to(&hub, &pool, &fifth, &also).await;
    let uri = format!(
        "/oidc/logout?id_token_hint={}",
        tokens["id_token"].as_str().unwrap()
    );
    assert_eq!(
        send(&hub, get(&uri, None)).await.status,
        StatusCode::SEE_OTHER
    );
    next_logout_token(&pool, &mut rx).await;
    next_logout_token(&pool, &mut other_rx).await;

    // Expiry.
    let sixth = auth::create_session(&pool, alice, None).await.unwrap();
    sign_in_to(&hub, &pool, &sixth, &also).await;
    sqlx::query(
        "UPDATE sessions SET expires_at = now() - interval '1 minute' WHERE token_hash = $1",
    )
    .bind(auth::hash_token(&sixth))
    .execute(&pool)
    .await
    .unwrap();
    let state = state(&pool, Some(ISSUER));
    assert_eq!(
        auth::prune_sessions(&state, Timestamp::now())
            .await
            .unwrap(),
        1
    );
    next_logout_token(&pool, &mut other_rx).await;

    // The account's removal ends its sessions: the apps are collected first.
    let (bob, bob_cookie) = signed_in(&pool, "bob").await;
    let id = sign_in_to(&hub, &pool, &bob_cookie, &told).await;
    sign_in_to(&hub, &pool, &bob_cookie, &silent).await;
    let notices = logout::collect(&pool, &logout::Ended::User(bob))
        .await
        .unwrap();
    assert_eq!(notices.len(), 1, "only the app with a URI");
    assert!(format!("{notices:?}").contains(id["sid"].as_str().unwrap()));
}

#[tokio::test]
async fn a_failed_delivery_is_retried_without_following_redirects() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let seen = Arc::new(AtomicUsize::new(0));
    let counter = seen.clone();
    let app = Router::new()
        .route(
            "/flaky",
            axum::routing::post(move || {
                let n = counter.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n < 2 {
                        StatusCode::SERVICE_UNAVAILABLE
                    } else {
                        StatusCode::OK
                    }
                }
            }),
        )
        .route(
            "/moved",
            axum::routing::post(|| async { (StatusCode::FOUND, [(header::LOCATION, "/flaky")]) }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let wait = [Duration::from_millis(10); 2];

    logout::deliver_for_test(&format!("{base}/flaky"), "t", &wait)
        .await
        .unwrap();
    assert_eq!(seen.load(Ordering::SeqCst), 3);

    seen.store(0, Ordering::SeqCst);
    let err = logout::deliver_for_test(&format!("{base}/moved"), "t", &wait)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("302"), "{err}");
    assert_eq!(
        seen.load(Ordering::SeqCst),
        0,
        "the redirect is not followed"
    );
}

/// A project of the test server, with no domain.
async fn project(pool: &PgPool, name: &str) -> Uuid {
    let server = crate::projects::tests::server(pool).await;
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO projects (id, server_id, name, path, state)
         VALUES ($1, $2, $3, '/srv/' || $3, 'ready')",
    )
    .bind(id)
    .bind(server)
    .bind(name)
    .execute(pool)
    .await
    .unwrap();
    id
}

#[sqlx::test]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn a_member_signs_in_only_to_the_apps_of_its_projects(pool: PgPool) {
    let hub = hub(&pool);
    let (_, cookie) = signed_in(&pool, "alice").await;
    let (chat, wiki) = (project(&pool, "chat").await, project(&pool, "wiki").await);
    let (chat_app, chat_secret) = create_app(
        &hub,
        &cookie,
        json!({ "project_id": chat, "refresh_tokens": true }),
    )
    .await;
    let chat_secret = chat_secret.unwrap();
    let (wiki_app, _) = create_app(&hub, &cookie, json!({ "project_id": wiki })).await;
    let (workspace_app, _) = create_app(&hub, &cookie, json!({})).await;
    let (bob, bob_cookie) = signed_in(&pool, "bob").await;
    sqlx::query("UPDATE users SET role = 'member' WHERE id = $1")
        .bind(bob)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO user_projects (user_id, project_id) VALUES ($1, $2)")
        .bind(bob)
        .bind(chat)
        .execute(&pool)
        .await
        .unwrap();

    // Another project's app, or an app of no project: back to the app, refused.
    for client_id in [&wiki_app, &workspace_app] {
        let res = send(&hub, get(&authorize_uri(client_id, &[]), Some(&bob_cookie))).await;
        assert_eq!(res.status, StatusCode::SEE_OTHER);
        let back = res.location();
        assert!(back.as_str().starts_with(REDIRECT), "{back}");
        assert_eq!(param(&back, "error").as_deref(), Some("access_denied"));
        assert_eq!(param(&back, "state").as_deref(), Some("the state"));
        assert_eq!(param(&back, "code"), None);
    }
    // An administrator gets in everywhere.
    code_for(&hub, &cookie, &workspace_app, &[]).await;

    // Its project's app: in.
    let code = code_for(&hub, &bob_cookie, &chat_app, &[]).await;
    let res = exchange(&hub, &chat_app, Some(&chat_secret), &code, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text);
    let refresh_token = res.json()["refresh_token"].as_str().unwrap().to_owned();

    // The project taken away: neither a code issued before nor a refresh
    // gives tokens any more.
    let code = code_for(&hub, &bob_cookie, &chat_app, &[]).await;
    sqlx::query("DELETE FROM user_projects WHERE user_id = $1")
        .bind(bob)
        .execute(&pool)
        .await
        .unwrap();
    let res = exchange(&hub, &chat_app, Some(&chat_secret), &code, None).await;
    assert_eq!(res.json()["error"], "invalid_grant");
    let pairs = [
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token.as_str()),
    ];
    let res = send(
        &hub,
        post_form("/oidc/token", &pairs, Some((&chat_app, &chat_secret))),
    )
    .await;
    assert_eq!(res.json()["error"], "invalid_grant");
    let res = send(&hub, get(&authorize_uri(&chat_app, &[]), Some(&bob_cookie))).await;
    assert_eq!(
        param(&res.location(), "error").as_deref(),
        Some("access_denied")
    );
}
