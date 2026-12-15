# Sign in to other apps with hinoko

hinoko is an OpenID Connect provider. The other apps on your servers, such as dashboards, admin tools and internal apps, can offer "sign in with hinoko" to the hinoko accounts. They need no logins of their own and no separate identity provider.

## Turn it on

1. Set the hub's public base URL in `.env`, as browsers and apps reach it:

   ```
   HINOKO_PUBLIC_URL=https://hinoko.example.com
   ```

2. Apply it:

   ```sh
   docker compose up -d
   ```

The URL is the issuer of the ID tokens. The users' browsers and the apps' servers must both reach the hub there. Use a public HTTPS address, as in [HTTPS with a reverse proxy](production.md#https-with-a-reverse-proxy), or an address inside the [VPN](vpn.md) when the apps run there too. Without the URL, the provider is off and its endpoints do not exist.

| Endpoint | URL |
| --- | --- |
| Issuer | `https://hinoko.example.com` |
| Discovery | `https://hinoko.example.com/.well-known/openid-configuration` |
| Authorization | `https://hinoko.example.com/oidc/authorize` |
| Token | `https://hinoko.example.com/oidc/token` |
| Userinfo | `https://hinoko.example.com/oidc/userinfo` |
| JWKS | `https://hinoko.example.com/oidc/jwks` |
| Revocation | `https://hinoko.example.com/oidc/revoke` |
| End session | `https://hinoko.example.com/oidc/logout` |

## Register an app

1. On the project's page, open **Sign in with hinoko** and choose **Add an app**. The project's domains are suggested as redirect URIs. For an app of no project, use the **Sign-in** page instead. It lists every app, with the issuer and discovery URLs.
2. Fill in the fields below.
3. Copy the **client id** and, unless the app is public, the **client secret**. The secret is shown once. The hub keeps only its hash.

| Field | What to enter |
| --- | --- |
| **Name** | The name shown in the activity journal and with the app tokens of the **Sign-in** page. |
| **Project** | Optional. The app is then listed on that project's page, and its sign-ins appear in that project's activity. |
| **Redirect URIs** | Where the app receives the sign-in, one per line. The app's documentation names it, such as `https://grafana.example.com/login/generic_oauth` for Grafana. It must match what the app sends character for character: scheme, host, port, path and query. |
| **Sign-out redirect URIs** | Optional. Where the app may send the browser after signing out of hinoko. |
| **Back-channel logout URI** | Optional. Where hinoko tells the app that the hub session it was signed in from has ended. See [Back-channel logout](#back-channel-logout). |
| **The app requires the session ID (sid)** | Tick it when the app asks for it. hinoko sends `sid` either way. |
| **Public app** | For an app that runs entirely in the browser and cannot keep a secret. It gets no secret and must use PKCE. Leave it off for an app with a server side. |
| **Refresh tokens** | Lets the app renew its access token without sending the user back to hinoko. |

Later changes:

- **Replace secret** issues a new secret. The old one stops working at once.
- A disabled app cannot sign anyone in, and what it holds is revoked.
- Removing an app does the same for good.

### Who signs in

There is no consent screen. The workspace registers its apps and trusts them.

- Every administrator signs in to every app.
- A member signs in only to the apps of the projects it was given. See [Accounts](production.md#accounts).
- Only administrators sign in to an app of no project.
- Any other account gets `access_denied`.
- Moving an app to another project signs the members who lose it out of the app.

Signing in to an app goes through the hub's own sign-in page and session. The same failed sign-in limit and sign-in journal apply. An account already signed in to hinoko goes straight through.

## Configure the app

Most apps only need the issuer or the discovery URL, the client id and the secret. Others need the endpoints of the table above.

| Setting | Value |
| --- | --- |
| Scopes | `openid profile`, and `email` when the app needs an address |
| Client authentication | `client_secret_basic` or `client_secret_post`. `none` for a public app. |
| PKCE | `S256`. Required for a public app, recommended for the others. |
| User id claim | `sub`, the account's id, which never changes |
| Username claim | `preferred_username` |
| Display name claim | `name`, the username for now |
| Email claim | `email`, with the `email` scope |
| ID token signature | `RS256` |

Supported:

- the authorization code flow with PKCE `S256`;
- discovery and JWKS;
- the token endpoint, with authorization codes and refresh tokens;
- userinfo;
- revocation, [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009);
- RP-initiated logout and [back-channel logout](#back-channel-logout).

Not supported: the implicit and hybrid flows, request objects, dynamic client registration and front-channel logout.

### Email address

An account sets its email address on the **Profile** page. Two accounts cannot have the same address, whatever the case.

With the `email` scope, the ID token and userinfo carry `email` and `email_verified`. An account without an address sends neither claim. An app that requires one refuses that account until it sets one.

hinoko sends no email, so it cannot check that an address belongs to its owner. The account's role sets `email_verified`:

| Role | `email_verified` | Why |
| --- | --- | --- |
| Administrator | `true` | Administrators are trusted with root on the servers. |
| Member | `false` | A member could enter the address of someone the app already knows. |

- A role change applies from the next ID token or userinfo answer.
- An app that refuses an unverified address refuses every member with an address.
- Any account can enter any address. Never let an app link or merge accounts with its own users by email.

### Example: Open WebUI

1. Register the app with the redirect URI `https://chat.example.com/oauth/oidc/callback`, with your Open WebUI's address.
2. Set these environment variables on Open WebUI:

   ```
   ENABLE_OAUTH_SIGNUP=true
   OAUTH_CLIENT_ID=<the client id>
   OAUTH_CLIENT_SECRET=<the client secret>
   OPENID_PROVIDER_URL=https://hinoko.example.com/.well-known/openid-configuration
   OAUTH_SCOPES=openid email profile
   OAUTH_PROVIDER_NAME=hinoko
   ```

3. Give each account that signs in an email address on its hinoko profile. Open WebUI creates the user from the `email` claim.

Leave `OAUTH_MERGE_ACCOUNTS_BY_EMAIL` off. Any account can enter any address. Merging by email would let it take over another user's account in Open WebUI.

## Tokens and sessions

| Item | Lifetime and rules |
| --- | --- |
| Authorization code | Works once, for 60 seconds, for the app and the redirect URI it was issued to. A code used twice revokes the tokens of its first use. |
| Access token | One hour. |
| ID token | One hour. |
| Refresh token | Each refresh gives a new refresh token, and the old one stops working. |

Send each refresh token once, even after a network error. A used refresh token sent again means someone else holds a copy. Every token of that sign-in is then revoked, and the app must sign in again. The activity journal notes it.

Everything an app holds comes from one hub session. These revoke it:

- signing out of hinoko;
- signing that session out from the **Sign-in** page;
- the session's expiry.

The **Sign-in** page lists the app tokens of every account, with a **Revoke** button. The account stays signed in to hinoko. Signing in to the app again gives new tokens.

Signing out from an app:

- The app's sign-out link, `end_session_endpoint`, with the ID token it got as `id_token_hint`, signs the browser out of hinoko. It then goes to one of the app's sign-out redirect URIs, or to the hub.
- Without an ID token, nobody is signed out.

Other rules:

- The activity journal records the sign-ins to an app, once per hub session, and the changes of an app.
- `prompt=none` gets `login_required` when the browser has no hub session.
- `prompt=login` and `max_age` do not force a new sign-in. The ID token's `auth_time` tells the app when the account signed in to hinoko.

## Back-channel logout

An app that keeps its own session cookie stays signed in after the hub session ends, unless hinoko tells it. Set a **Back-channel logout URI** on the app to get the message. hinoko follows OpenID Connect Back-Channel Logout 1.0. The discovery document advertises `backchannel_logout_supported` and `backchannel_logout_session_supported`.

hinoko sends a `POST` to the URI, in the background, when a hub session the app was signed in from ends:

- the account signs out;
- the session is signed out from the **Sign-in** page or the profile;
- the app's own sign-out;
- the account is removed;
- the session expires.

It does the same when a member loses the app, because the app moved to another project or its project was removed. Apps without a URI are not called.

The body is `application/x-www-form-urlencoded` with a single `logout_token`. It is a JWT signed like the ID tokens: RS256, a key of the JWKS, and the `typ` header `logout+jwt`. Its claims:

| Claim | Value |
| --- | --- |
| `iss`, `aud` | The issuer and the app's client id |
| `iat`, `exp` | Now, and 2 minutes later |
| `jti` | A random id, to reject a replay |
| `events` | `{"http://schemas.openid.net/event/backchannel-logout": {}}` |
| `sub` | The account's id, as in ID tokens |
| `sid` | The session id of the app's ID tokens. End only the app session that carries it. |

There is never a `nonce`.

- The app answers `200`, or any `2xx`, once it has ended the session.
- A delivery times out after 5 seconds.
- A network error, a `5xx` or a `429` is retried twice, after a pause.
- Redirects are not followed.
- A failure goes to the hub's log, not to the activity journal.

## Keys

The hub signs ID tokens with RSA keys of 2048 bits, which it generates and keeps in its database.

- A key signs for 30 days, then a new one takes over.
- The old key stays in the JWKS for 7 more days, so what it signed still verifies.
- Apps that cache the JWKS fetch it again when they meet a new key id.
