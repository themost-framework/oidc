# @themost/oidc

A simple OpenID Connect provider (OAuth 2.0 authorization server) built on the [MOST Web Framework](https://github.com/themost-framework/) (`@themost/data`, `@themost/express`).

It implements the authorization code flow of:

- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html) (authorization code flow, ID token, UserInfo)
- [OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html) (provider metadata, JWKS)
- [OAuth 2.0, RFC 6749](https://www.rfc-editor.org/rfc/rfc6749) (authorization code and refresh token grants)
- [PKCE, RFC 7636](https://www.rfc-editor.org/rfc/rfc7636) (S256, required for public clients)
- [Token Revocation, RFC 7009](https://www.rfc-editor.org/rfc/rfc7009) and [Token Introspection, RFC 7662](https://www.rfc-editor.org/rfc/rfc7662)
- [Bearer Token Usage, RFC 6750](https://www.rfc-editor.org/rfc/rfc6750) and the `iss` authorization response parameter ([RFC 9207](https://www.rfc-editor.org/rfc/rfc9207))

The project was scaffolded with `npx @themost/cli new project oidc-provider --template api`. Clients, codes, tokens and consents are `@themost/data` models (JSON schemas under `server/oidc/config/models`, served to the application by a schema loader), and the protocol endpoints are Express routers working through `req.context`.

> This is a development/reference implementation. Review the [limitations](#limitations) before exposing it to real users.

## Requirements

- Node.js 22 or later (`.nvmrc`). The SQLite adapter (`@themost/sqlite`, `better-sqlite3`) crashes on Node.js 20.

## Getting started

    nvm use            # Node.js 22
    npm install
    npm run build
    npm start          # http://localhost:3000

On first start the provider:

- creates the SQLite database `db/local.db` with the schemas and seed data below
- generates an RSA (RS256) signing key at `keys/signing-key.json` (mode 0600, git-ignored)

### Running with `npx @themost/oidc`

The package also ships a `bin` entry, so it can be run without cloning the repository:

    npx @themost/oidc                      # http://localhost:3000
    npx @themost/oidc --port 8080 --host 0.0.0.0

`--port`/`-p` and `--host`/`-h` default to `3000` and `localhost`. Run it from an empty directory you can write to: on first start it creates `db/local.db` and `keys/signing-key.json` **relative to the current working directory**, the same way `npm start` does. To keep using the same database and keys on later runs, run `npx @themost/oidc` again from that same directory, or point it elsewhere with `SQLITE_DATABASE` and `OIDC_KEY_PATH` (see [Configuration](#configuration)):

    mkdir my-oidc-provider && cd my-oidc-provider
    OIDC_ISSUER=https://auth.example.com/auth npx @themost/oidc --port 8080

Run the tests (each run uses its own database and key under the git-ignored `.tmp/` directory, not `db/local.db`):

    npm test

## Configuration

Settings live in `server/config/app.json` under `settings/oidc`:

| Setting                     | Default                 | Description                                                                 |
|-----------------------------|-------------------------|-----------------------------------------------------------------------------|
| `issuer`                    | `http://localhost:3000/auth` | Issuer identifier. The provider endpoints are mounted at its path (the provider context, `/auth` by default). Use `https` in production. |
| `keys.path`                 | `keys/signing-key.json` | Private JWK Set. Generated if missing. The first key signs; all keys are published. |
| `keys.alg`                  | `RS256`                 | Signing algorithm (only RS256 is supported)                                 |
| `keys.modulusLength`        | `2048`                  | RSA key size used when a key is generated                                   |
| `authorizationCodeLifetime` | `60`                    | Seconds an authorization code is valid                                     |
| `accessTokenLifetime`       | `3600`                  | Seconds an access token is valid                                            |
| `idTokenLifetime`           | `3600`                  | Seconds an ID token is valid                                                |
| `refreshTokenLifetime`      | `2592000`               | Absolute lifetime (seconds) of a refresh token family (30 days)             |
| `sessionLifetime`           | `28800`                 | Seconds the end-user session at the provider lasts                          |

Environment variables:

| Variable          | Description                                                                 |
|-------------------|-----------------------------------------------------------------------------|
| `OIDC_ISSUER`     | Overrides `settings/oidc/issuer`                                            |
| `OIDC_KEY_PATH`   | Overrides `settings/oidc/keys/path`                                         |
| `SQLITE_DATABASE` | Overrides the SQLite database file of the default adapter                  |

`settings/crypto/key` (generated by `@themost/cli`) signs the session and anti-CSRF cookies. Keep it, and `keys/`, out of version control.

### Key rotation

`keys/signing-key.json` is a JWK Set. To rotate, put a new private key first and keep the previous key after it until every ID token signed with it has expired; all keys are published at the `jwks_uri`, and each key has a `kid` (its RFC 7638 thumbprint) that appears in the ID token header.

## Endpoints

The provider endpoints live under the path of the issuer (`/auth` by default), so that the provider can be mounted next to the routes of another application without taking over the root. Change the context by changing `issuer` (e.g. `https://example.com/oidc`); the endpoints, the discovery metadata and the `Path` of the session and anti-CSRF cookies follow it. The OData service stays at `/api/`.

| Endpoint                                 | Methods   | Description                                                      |
|------------------------------------------|-----------|------------------------------------------------------------------|
| `/auth/.well-known/openid-configuration` | GET       | Provider metadata (Discovery 1.0)                                |
| `/auth/.well-known/jwks.json`            | GET       | Public signing keys                                              |
| `/auth/authorize`                        | GET, POST | Authorization endpoint with login and consent pages             |
| `/auth/token`                            | POST      | `authorization_code`, `refresh_token` and `client_credentials` grants |
| `/auth/userinfo`                         | GET, POST | Claims of the end-user for the granted scope                     |
| `/auth/revoke`                           | POST      | Token revocation (RFC 7009)                                      |
| `/auth/introspect`                       | POST      | Token introspection (RFC 7662), confidential clients only        |
| `/auth/logout`                           | GET       | Ends the end-user session at the provider                        |
| `/api/`                                  | *         | `@themost/express` OData service; accepts access tokens issued by this provider |

### Behavior

- **Authorization requests** need `response_type=code`, the `openid` scope, a registered `redirect_uri` (exact string match) and, for public clients, `code_challenge` with `code_challenge_method=S256`. Without a `scope` parameter the request gets the default scopes of the client (RFC 6749 3.3). Unknown scope values, disabled scopes and scopes which are neither default nor optional scopes of the client are dropped. `state`, `nonce`, `prompt` (`none`, `login`, `consent`, `select_account`), `max_age` and `login_hint` are supported. An invalid `client_id` or `redirect_uri` renders an error page; all other errors are redirected to the client with `error`, `error_description`, `state` and `iss`.
- **Authorization codes** are random 256-bit values, stored as SHA-256 hashes, valid for 60 seconds, and single-use. Presenting a used code again revokes every token issued for it.
- **Client authentication**: `client_secret_basic`, `client_secret_post` or `none` (public clients). A client must use the method it is registered with. Client secrets and user passwords are stored as salted scrypt hashes.
- **Tokens**: access and refresh tokens are opaque random values stored as SHA-256 hashes. Refresh tokens are rotated on every use and keep the absolute expiration of the grant; reusing a rotated refresh token revokes the whole grant. A refresh request may narrow the scope.
- **Client credentials** (RFC 6749 4.4): a confidential client registered for the `client_credentials` grant gets an access token on its own behalf, with no refresh token and no ID token. The scope defaults to the default scopes of the client; a requested `scope` may contain only its default and optional scopes, otherwise the request fails with `invalid_scope`. End-user scopes (`openid`, `profile`, `email`, `address`, `phone`, `offline_access`) are never granted. These tokens have no `sub`: introspection returns them without `sub` and `username`, `/userinfo` rejects them with `insufficient_scope`, and the OData service treats them as anonymous. Resource servers check them through `/introspect`. Service scopes such as `api:read` are `OAuthScope` items marked as not discoverable, so they are not listed in `scopes_supported`. Public clients cannot be registered for this grant, and clients without the `authorization_code` grant need no redirect URIs.
- **ID tokens** are RS256 JWTs with `iss`, `sub`, `aud`, `exp`, `iat`, `auth_time`, `nonce` (if sent) and `at_hash`, and `kid` in the header. `sub` is a random GUID per user (`OAuthUser.subject`). An ID token is also returned on refresh, without `nonce` and with the original `auth_time`.
- **UserInfo** returns `sub` plus `name`, `given_name`, `family_name`, `middle_name`, `preferred_username`, `picture`, `locale` for `profile` and `email`, `email_verified` for `email`. Tokens are accepted in the `Authorization` header or in a form-encoded POST body.
- **Revocation**: revoking a refresh token revokes the access tokens of the same grant. Unknown tokens return 200; a token issued to another client returns `invalid_request`.
- **Consent** is stored per user and client (`OAuthConsent` model). End-users can list and withdraw their consents through the OData service (`GET/DELETE /api/OAuthConsents`) with an access token; withdrawing a consent revokes the client's tokens for that user (listener `RevokeTokensOnConsentWithdrawal`).
- The login and consent pages use an anti-CSRF token (double-submit signed cookie), are not frameable, and auto-escape all output.

## Data models

The models of the provider are prefixed with `OAuth` and live in `server/oidc/config/models`, apart from the models of the application (`server/config/models`, the framework models `User`, `Group`, `UserCredential`, ... used as they are). The application gets them through a `@themost/data` schema loader (see [Schema loader](#schema-loader)), so they can be added to any existing @themost application without clashing with its own names.

| Model               | Description                                                                      | Access |
|---------------------|----------------------------------------------------------------------------------|--------|
| `User`              | The `User` model of the @themost framework, unchanged (the template's `admin` user is seeded without credentials) | Administrators; a user reads own record |
| `OAuthUser`          | Inherits `User` and adds the OpenID Connect attributes: `subject` (sub), `givenName`, `familyName`, `middleName`, `email`, `emailVerified`, `locale` | Administrators; a user reads own record |
| `UserCredential`    | Template model; `userPassword` hashed with scrypt by the `HashUserPassword` listener | hidden |
| `OAuthClient`       | `clientId`, `clientSecret` (hash), `redirectUris`, `grantTypes`, `responseTypes`, `defaultScopes`, `optionalScopes`, `tokenEndpointAuthMethod`, `requireConsent`, `enabled`; validated by `ValidateOAuthClient` | Administrators |
| `OAuthScope`        | `name` (unique scope value), `description` (shown on the consent page), `enabled`, `discoverable` (listed in `scopes_supported`) | Administrators |
| `OAuthAuthorizationCode` | Code hash, client, user, redirect URI, scope, nonce, PKCE challenge, `authTime`, `expiresAt`, `used` | hidden |
| `OAuthAccessToken`  | Token hash, grant, client, user, scope, `authTime`, `expiresAt`, `revoked`        | hidden |
| `OAuthRefreshToken` | Same as `OAuthAccessToken`                                                            | hidden |
| `OAuthConsent`      | User, client and consented scope                                                 | Administrators; a user reads and deletes own consents |

`OAuthUser` uses @themost model inheritance (`"inherits": "User"`): its fields live in `OAuthUserBase`, which shares its `id` with `UserBase`, so an `OAuthUser` is also a `User` (with groups, credentials and privileges) and models that refer to `User` (tokens, codes, consents) work for it unchanged. Only an `OAuthUser` can sign in at the provider, since every end-user needs a subject identifier; a plain `User` such as `admin` cannot. To add an end-user, insert an `OAuthUser`, not a `User`:

    cat > /tmp/user.json <<'JSON'
    [{
      "name": "bob",
      "givenName": "Bob",
      "familyName": "Example",
      "email": "bob@example.com",
      "emailVerified": true,
      "groups": [{ "name": "Users" }],
      "userCredentials": { "userPassword": "a-long-random-password" }
    }]
    JSON
    npx themost import /tmp/user.json --model OAuthUser

### Scopes

The available scope values are `OAuthScope` items; the seed adds `openid`, `profile` and `email` (discoverable) and `api:read`, `api:write` (not discoverable). A client is associated with two collections of them (many-to-many, junction tables `OAuthClientDefaultScopes` and `OAuthClientOptionalScopes`):

- `defaultScopes` are granted when a request has no `scope` parameter, and may also be requested explicitly;
- `optionalScopes` are granted only when the client requests them.

A client may request any of its default or optional scopes. Disabling a scope (`enabled: false`) withdraws it from every client and from the provider metadata. The provider metadata lists the enabled, discoverable scopes in `scopes_supported`, and the consent page shows the `description` of each requested scope.

The classes and listeners of the OAuth models are in `server/oidc/models` and `server/oidc/listeners`; `OAuthUser` has no class of its own and uses the class of the application's `User`. The `KeyStoreService` and `TokenService` application services are in `server/services` (registered in `app.json`).

### Schema loader

`server/oidc/OAuthSchemaLoader.js` is a `@themost/data` schema loader (a `FileSchemaLoaderStrategy`) which serves the schemas of `server/oidc/config/models`. Register it under `settings/schema/loaders` of an application's `app.json`; `loaderType` is resolved like any module of the application (a path relative to its execution path, or a package name):

    "settings": {
        "schema": {
            "loaders": [
                { "loaderType": "./oidc/OAuthSchemaLoader#OAuthSchemaLoader" }
            ]
        }
    }

- `DefaultSchemaLoaderStrategy` asks the loader for every model it does not find in the application's own `config/models`, so an application can override an OAuth model by adding a schema with the same name.
- The schemas declare their classes (`classPath`) and listeners relative to `server/oidc`; the loader resolves them to absolute paths, so they load from any application regardless of its execution path.
- The OData service lists the models of the loader, so `OAuthClients`, `OAuthScopes`, `OAuthUsers` and `OAuthConsents` appear in `/api/$metadata` (token models are hidden).
- `OAuthUser` inherits `User`, so the application must define `User` (every @themost API project does).

The schema loader only provides the data models. The provider endpoints (`server/routes`), the protocol helpers (`server/oidc`) and the `TokenService`/`KeyStoreService` services are still wired by `server/app.js` and `app.json`.

### Adding a client

Insert an `OAuthClient` with a plain secret; the `ValidateOAuthClient` listener validates the metadata and hashes the secret. For example, with the `themost` CLI:

    cat > /tmp/client.json <<'JSON'
    [{
      "clientId": "my-app",
      "name": "My application",
      "clientSecret": "a-long-random-secret",
      "redirectUris": ["https://my-app.example.com/callback"],
      "grantTypes": ["authorization_code", "refresh_token"],
      "responseTypes": ["code"],
      "defaultScopes": [{ "name": "openid" }, { "name": "profile" }],
      "optionalScopes": [{ "name": "email" }],
      "tokenEndpointAuthMethod": "client_secret_basic"
    }]
    JSON
    npx themost import /tmp/client.json --model OAuthClient

## Test data

The seed data is for development only. These credentials are random test values generated for this project; never use them outside a local environment.

| Kind                | Identifier                 | Secret                                          | Notes |
|---------------------|----------------------------|-------------------------------------------------|-------|
| User                | `alice`                    | `test-gU12ZTLRvrL0`                             | Alice Example, alice@example.com (verified) |
| Confidential client | `test-confidential-client` | `test-secret-9xc_whVyiNrvcsykSxOug7u9XLMTogt5` | `client_secret_basic`, redirect `http://localhost:8080/callback`, default scopes `openid profile email` |
| Public client       | `test-public-client`       | (none)                                          | `none` + PKCE S256, redirect `http://localhost:8081/callback` or `http://127.0.0.1:8081/callback`, default scopes `openid profile`, optional `email` |
| Service client      | `test-service-client`      | `test-secret-V5Z0CC9d1vquJUWwdsfIkPTLkxY1xWPr` | `client_secret_basic`, `client_credentials` grant only, default scope `api:read`, optional `api:write` |

The seed files (`User.json`, `OAuthClient.json`) contain only the scrypt hashes. The template's `admin` user is seeded without credentials.

## Walk-through: authorization code flow with PKCE

Start the server (`npm start`) and run the following in another shell (bash or zsh). In a real client, the user agent opens the authorization URL; here `curl` plays the browser, keeping cookies in `cookies.txt`.

1. Create a PKCE code verifier and challenge, a `state` and a `nonce`:

       ISSUER=http://localhost:3000/auth
       CLIENT_ID=test-public-client
       REDIRECT_URI=http://localhost:8081/callback
       CODE_VERIFIER=$(openssl rand -base64 48 | tr -d '\n=' | tr '/+' '_-')
       CODE_CHALLENGE=$(printf '%s' "$CODE_VERIFIER" | openssl dgst -sha256 -binary | openssl base64 | tr -d '\n=' | tr '/+' '_-')
       STATE=$(openssl rand -hex 16)
       NONCE=$(openssl rand -hex 16)
       PARAMS=(--data-urlencode "client_id=$CLIENT_ID" --data-urlencode "redirect_uri=$REDIRECT_URI" \
               --data-urlencode "response_type=code" --data-urlencode "scope=openid profile email" \
               --data-urlencode "state=$STATE" --data-urlencode "nonce=$NONCE" \
               --data-urlencode "code_challenge=$CODE_CHALLENGE" --data-urlencode "code_challenge_method=S256")

   In a browser you would open `$ISSUER/authorize?client_id=...&code_challenge=...` and sign in there.

2. Request authorization. The provider answers with a login page; read its anti-CSRF token:

       curl -s -G -c cookies.txt -b cookies.txt "$ISSUER/authorize" "${PARAMS[@]}" -o login.html
       CSRF=$(sed -n 's/.*name="_csrf" value="\([^"]*\)".*/\1/p' login.html)

3. Sign in as `alice`. The provider answers with the consent page:

       curl -s -c cookies.txt -b cookies.txt "$ISSUER/authorize" "${PARAMS[@]}" \
         --data-urlencode "_csrf=$CSRF" --data-urlencode "action=login" \
         --data-urlencode "username=alice" --data-urlencode "password=test-gU12ZTLRvrL0" -o consent.html
       USER_SUB=$(sed -n 's/.*name="user" value="\([^"]*\)".*/\1/p' consent.html)

4. Allow access. The provider redirects to the client with `code`, `state` and `iss`:

       LOCATION=$(curl -s -o /dev/null -w '%{redirect_url}' -c cookies.txt -b cookies.txt "$ISSUER/authorize" "${PARAMS[@]}" \
         --data-urlencode "_csrf=$CSRF" --data-urlencode "action=consent" \
         --data-urlencode "decision=allow" --data-urlencode "user=$USER_SUB")
       echo "$LOCATION"   # http://localhost:8081/callback?code=...&state=<STATE>&iss=http%3A%2F%2Flocalhost%3A3000%2Fauth
       CODE=$(printf '%s' "$LOCATION" | sed -n 's/.*[?&]code=\([^&]*\).*/\1/p')

   The client must check that `state` (and `iss`) match what it sent.

5. Exchange the code within 60 seconds (public client: `client_id` plus `code_verifier`):

       curl -s "$ISSUER/token" \
         -d grant_type=authorization_code -d "code=$CODE" \
         --data-urlencode "redirect_uri=$REDIRECT_URI" -d "client_id=$CLIENT_ID" \
         -d "code_verifier=$CODE_VERIFIER" > tokens.json
       cat tokens.json
       # {"access_token":"...","token_type":"Bearer","expires_in":3600,"scope":"openid profile email","refresh_token":"...","id_token":"eyJ..."}
       ACCESS_TOKEN=$(node -p "require('./tokens.json').access_token")
       REFRESH_TOKEN=$(node -p "require('./tokens.json').refresh_token")

   A confidential client authenticates instead, e.g. with `client_secret_basic`:

       curl -s "$ISSUER/token" -u "test-confidential-client:test-secret-9xc_whVyiNrvcsykSxOug7u9XLMTogt5" \
         -d grant_type=authorization_code -d "code=$CODE" --data-urlencode "redirect_uri=http://localhost:8080/callback"

6. Validate the ID token in the client against `$ISSUER/.well-known/jwks.json` (signature, `iss`, `aud` = client id, `exp`, `nonce`, `at_hash`). To look at its claims:

       node -p "JSON.parse(Buffer.from(require('./tokens.json').id_token.split('.')[1], 'base64url'))"

7. Call the UserInfo endpoint:

       curl -s "$ISSUER/userinfo" -H "Authorization: Bearer $ACCESS_TOKEN"
       # {"sub":"...","name":"Alice Example","given_name":"Alice","family_name":"Example","preferred_username":"alice","locale":"en-US","email":"alice@example.com","email_verified":true}

8. Refresh the tokens (the refresh token is rotated; keep the new one):

       curl -s "$ISSUER/token" -d grant_type=refresh_token -d "refresh_token=$REFRESH_TOKEN" -d "client_id=$CLIENT_ID" > tokens.json
       ACCESS_TOKEN=$(node -p "require('./tokens.json').access_token")
       REFRESH_TOKEN=$(node -p "require('./tokens.json').refresh_token")

9. Introspect (confidential clients only) and revoke:

       curl -s "$ISSUER/introspect" -u "test-confidential-client:test-secret-9xc_whVyiNrvcsykSxOug7u9XLMTogt5" -d "token=$ACCESS_TOKEN"
       # {"active":true,"scope":"openid profile email","client_id":"test-public-client","username":"alice",...}
       curl -s -i "$ISSUER/revoke" -d "token=$REFRESH_TOKEN" -d "token_type_hint=refresh_token" -d "client_id=$CLIENT_ID"
       # HTTP/1.1 200 OK  (the access tokens of the grant are revoked too)

## Walk-through: client credentials grant

A service gets a token on its own behalf, with no end-user and no browser:

    ISSUER=http://localhost:3000/auth
    curl -s "$ISSUER/token" -u "test-service-client:test-secret-V5Z0CC9d1vquJUWwdsfIkPTLkxY1xWPr" \
         -d grant_type=client_credentials -d "scope=api:read"
    # {"access_token":"...","token_type":"Bearer","expires_in":3600,"scope":"api:read"}

Leave out `scope` to get the default scopes of the client (`api:read`); `scope=api:read api:write` adds the optional `api:write`. The API that receives the token checks it at `$ISSUER/introspect`, authenticating as a confidential client.

## Project structure

    ├── db/                     SQLite database (db/local.db, git-ignored)
    ├── keys/                   signing keys (generated, git-ignored)
    ├── server/
    │   ├── app.js              Express application (OIDC routers, OData service at /api/)
    │   ├── standalone.js       entry point (--port, --host)
    │   ├── config/
    │   │   ├── app.json        settings (crypto, auth, schema loaders, oidc), adapters, services
    │   │   └── models/         framework model schemas (User, Group, UserCredential, ...)
    │   ├── listeners/          HashUserPassword, SetUserCredentials
    │   ├── models/             framework model classes (User, Group, ...)
    │   ├── oidc/               protocol helpers (settings, crypto, client auth, session, bearer tokens, errors)
    │   │   ├── OAuthSchemaLoader.js   schema loader of the OAuth models
    │   │   ├── config/models/  OAuth model schemas (OAuthClient, OAuthUser, OAuthAccessToken, ...)
    │   │   ├── models/         OAuth model classes
    │   │   └── listeners/      ValidateOAuthClient, RevokeTokensOnConsentWithdrawal
    │   ├── routes/             oidc, discovery, authorize, token, userinfo, revocation, index
    │   ├── services/           KeyStoreService, TokenService
    │   └── views/              login, consent and error pages (Twig)
    └── test/
        ├── oidc.test.js            Jest + supertest tests of the provider (run against server/ via babel-jest)
        └── schema-loader.test.js   the schema loader in a bare host application

## Limitations

Deliberately left out to keep the project small:

- Implicit and hybrid flows (`response_type` other than `code`), `response_mode` other than `query`, and the resource owner password grant.
- `request`/`request_uri` objects, the `claims` request parameter, pairwise subject identifiers, signed or encrypted UserInfo responses, `acr`/`amr`, `offline_access` semantics (refresh tokens are issued to every client registered for the `refresh_token` grant).
- Dynamic client registration, `private_key_jwt`/`client_secret_jwt` client authentication, mTLS, DPoP, PAR, JWT access tokens.
- Session management, front/back-channel logout and RP-initiated logout (`/logout` only clears the provider session).
- `id_token_hint`, `display`, `ui_locales` and `acr_values` are accepted but ignored; `updated_at` is not released.
- Rate limiting, account lockout after failed logins, and password management screens.
- Single-use codes rely on a read-then-update in one process; a multi-instance deployment needs an atomic conditional update or a shared lock.
