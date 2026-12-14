# Sign in to other apps with hinoko

hinoko is an OpenID Connect provider: the other apps on your servers (dashboards, admin tools, internal apps) can offer "sign in with hinoko" with the hinoko accounts, instead of keeping their own logins or needing a separate identity provider.

- Signing in to an app goes through the hub's own sign-in page and session: the same failed sign-in limit and sign-in journal. An account already signed in to hinoko goes straight through.
- There is no consent screen: apps are registered by the workspace and trusted. Every administrator can sign in to every app. A member only signs in to the apps of the projects it was given (see [Accounts](production.md#accounts)). Any other app, or an app of no project, gets `access_denied`.
- Supported: the authorization code flow with PKCE (`S256`), discovery, JWKS, token (authorization code and refresh token), userinfo, revocation ([RFC 7009](https://www.rfc-editor.org/rfc/rfc7009)), RP-initiated logout and [back-channel logout](#back-channel-logout). Not supported: the implicit and hybrid flows, request objects, dynamic client registration, front-channel logout.

## Turn it on

Set `HINOKO_PUBLIC_URL` in `.env` to the hub's public base URL, as browsers and apps reach it, then `docker compose up -d`:

```
HINOKO_PUBLIC_URL=https://hinoko.example.com
```

It is the issuer of the ID tokens. Both the users' browsers and the apps' servers must reach the hub at that URL: a public HTTPS address ([HTTPS with a reverse proxy](production.md#https-with-a-reverse-proxy)), or an address inside the [VPN](vpn.md) when the apps run there too. Without it, the provider is off and its endpoints do not exist.

| What | Where |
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

On the project's page, **Sign in with hinoko** → **Add an app** adds an app to that project, with its domains suggested as redirect URIs. The **Sign-in** page lists every app, with the issuer and discovery URLs, and adds the apps that belong to no project. Fill in:

- **Name**: shown in the activity journal and with the app tokens of the sign-in page.
- **Project** (optional): the project the app belongs to; the app is then listed on that project's page and its sign-ins appear in that project's activity. Members sign in only to the apps of their projects, so only administrators sign in to an app of no project. Moving the app to another project signs the members who lose it out of the app.
- **Redirect URIs**: where the app receives the sign-in, one per line, compared character for character with what the app sends (scheme, host, port, path and query). The app's documentation names it, e.g. `https://grafana.example.com/login/generic_oauth` for Grafana.
- **Sign-out redirect URIs** (optional): where the app may send the browser after signing out of hinoko.
- **Back-channel logout URI** (optional): where hinoko tells the app that a hub session it was signed in from has ended (see below). Tick **The app requires the session ID (sid)** if the app asks for it; hinoko sends `sid` either way.
- **Public app**: for an app that runs entirely in the browser and cannot keep a secret. It gets no secret and must use PKCE. Leave it off for an app with a server side.
- **Refresh tokens**: lets the app renew its access token without sending the user back to hinoko.

hinoko gives the app a **client id** and, unless the app is public, a **client secret**. The secret is shown once; only its hash is stored. **Replace secret** issues a new one and the old one stops working at once. A disabled app cannot sign anyone in, and what it holds is revoked; removing an app does the same for good.

## Configure the app

Most apps only need the issuer (or the discovery URL), the client id and the secret; the others need the endpoints of the table above. Then:

| Setting | Value |
| --- | --- |
| Scopes | `openid profile email` (`email` only when the app needs an address) |
| Client authentication | `client_secret_basic` or `client_secret_post`; `none` for a public app |
| PKCE | `S256`; required for a public app, recommended for the others |
| User id claim | `sub`: the account's id, which never changes |
| Username claim | `preferred_username` |
| Display name claim | `name` (the username for now) |
| Email claim | `email`, with the `email` scope |
| ID token signature | `RS256` |

### Email address

An account can have an email address. Set it on the **Profile** page. Two accounts cannot have the same address, whatever the case.

With the `email` scope, the ID token and userinfo carry `email` and `email_verified`. An account without an address sends neither claim. An app that requires one refuses that account until it sets one.

hinoko sends no email, so it cannot check that an address belongs to its owner. The account's role sets `email_verified`:

| Role | `email_verified` |
| --- | --- |
| Administrator | `true`. Administrators are trusted with root on the servers. |
| Member | `false`. A member could enter the address of someone the app already knows. |

A role change applies from the next ID token or userinfo answer. An app that refuses an unverified address refuses every member with an address.

Any account can enter any address. Do not let an app trust it to link or merge accounts with the app's own users.

### Example: Open WebUI

Register the app with the redirect URI `https://chat.example.com/oauth/oidc/callback` (your Open WebUI's address), then set these environment variables on Open WebUI:

```
ENABLE_OAUTH_SIGNUP=true
OAUTH_CLIENT_ID=<the client id>
OAUTH_CLIENT_SECRET=<the client secret>
OPENID_PROVIDER_URL=https://hinoko.example.com/.well-known/openid-configuration
OAUTH_SCOPES=openid email profile
OAUTH_PROVIDER_NAME=hinoko
```

Open WebUI creates the user from the `email` claim. Each account that signs in needs an email address on its hinoko profile.

Leave `OAUTH_MERGE_ACCOUNTS_BY_EMAIL` off. Any account can enter any address, so merging by email would let it take over another user's account in Open WebUI.

## Tokens and sessions

- Authorization codes work once, for 60 seconds, for the app and the redirect URI they were issued to. A code used twice revokes the tokens of its first use.
- Access tokens last one hour; ID tokens too. With refresh tokens on, each refresh gives a new refresh token and the old one stops working. A used refresh token sent again means someone else holds a copy. Every token of that sign-in is then revoked, the activity journal notes it, and the app must sign in again. Send each refresh token once, even after a network error.
- Everything an app holds comes from one hub session: signing out of hinoko, or signing that session out from the sign-in page, revokes it, and so does its expiry. The sign-in page lists the app tokens of every account, with a **Revoke** button; the account stays signed in to hinoko, and signing in to the app again gives new tokens.
- An app's sign-out link (`end_session_endpoint`) with the ID token it got (`id_token_hint`) signs the browser out of hinoko, then goes to one of the app's sign-out redirect URIs, or to the hub. Without an ID token, nobody is signed out.
- Sign-ins to an app (once per hub session), and app changes, are in the activity journal.
- `prompt=none` is answered with `login_required` when the browser has no hub session. `prompt=login` and `max_age` do not force a new sign-in: the ID token's `auth_time` tells the app when the account signed in to hinoko.

## Back-channel logout

An app that keeps its own session cookie stays signed in after the hub session ends, unless hinoko tells it. With a **Back-channel logout URI** set (OpenID Connect Back-Channel Logout 1.0), hinoko sends a `POST` to it, in the background, whenever a hub session the app was signed in from ends: signing out, signing the session out from the **Sign-in** page or the profile, the app's own sign-out, an account's removal, or the session's expiry. It does the same when a member loses the app: the app moved to another project, or its project removed. Apps without a URI are not called. The discovery document advertises `backchannel_logout_supported` and `backchannel_logout_session_supported`.

The body is `application/x-www-form-urlencoded` with a single `logout_token`: a JWT signed like ID tokens (RS256, a key of the JWKS, `typ` header `logout+jwt`) with these claims:

| Claim | Value |
| --- | --- |
| `iss`, `aud` | the issuer and the app's client id |
| `iat`, `exp` | now, and 2 minutes later |
| `jti` | a random id, to reject a replay |
| `events` | `{"http://schemas.openid.net/event/backchannel-logout": {}}` |
| `sub` | the account's id, as in ID tokens |
| `sid` | the session id of the app's ID tokens; end only the app session that carries it |

There is never a `nonce`. The app answers `200` (any `2xx`) once it has ended the session. A delivery times out after 5 seconds and is retried twice after a pause (a network error, a `5xx` or `429`); redirects are not followed. A failure is written to the hub's log, not to the activity journal.

## Keys

ID tokens are signed with RSA keys (2048 bits) the hub generates and keeps in its database. A key signs for 30 days, then a new one takes over; the old one stays in the JWKS for 7 more days so that what it signed still verifies. Apps that cache the JWKS fetch it again when they meet a new key id.
