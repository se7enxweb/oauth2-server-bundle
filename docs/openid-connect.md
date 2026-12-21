# OpenID Connect

The bundle can act as an **OpenID Connect 1.0 provider**. Another application (WordPress, Laravel, Drupal, Joomla, a
single-page or mobile app) then signs its users in through any standard OpenID Connect client library: it reads the
discovery document, sends the user to `/authorize` with the scope `openid`, gets a signed **ID token** with its tokens,
verifies it against the **JWKS** document, reads the user's claims at **userinfo** and signs the user out at the
**end-session** end point.

| Part | Supported |
|---|---|
| Flow | authorization code with PKCE (S256); PKCE is required for public clients (`require_code_challenge_for_public_clients`) |
| Scopes | `openid`, `profile`, `email` (added to `scopes.available` automatically) |
| ID token | RS256 (default) or ES256; `iss`, `sub`, `aud`, `exp`, `iat`, `auth_time`, `nonce`, `at_hash` and the claims of the scopes |
| Request parameters | `nonce`, `prompt` (`none`, `login`, `consent`, `select_account`), `max_age`, `state` |
| End points | discovery, JWKS, userinfo (GET, POST), end session (RP-initiated logout), token revocation (RFC 7009) |
| Client authentication | `client_secret_basic`, `client_secret_post`, `none` (public clients) |
| Errors | the token end point answers the JSON of RFC 6749, section 5.2; userinfo the Bearer errors of RFC 6750 |

## Configuration

```yaml
# config/packages/league_oauth2_server.yaml
league_oauth2_server:
    # ... authorization_server, resource_server, scopes, persistence as usual
    openid_connect:
        enabled: true
        # the address the bundle's routes are mounted at; never taken from the request
        issuer: 'https://www.example.com/oauth2'
        signing_algorithm: RS256          # or ES256
        id_token_ttl: 3600
        key_file: '%kernel.project_dir%/var/oauth2/openid-keys.json'
        key_store: null                   # service id of a KeyStoreInterface shared by every node of a cluster
        key_grace_period: 604800          # seconds a rotated key stays published
        key_rotation_days: 0              # 0: rotate only with the command
        grant_cache_pool: cache.app       # PSR-6 pool for nonce, auth_time and claims of the grants
        claims_provider: null             # service id of a ClaimsProviderInterface
        email_verified: false             # email_verified of the default claims provider
```

```yaml
# config/routes/league_oauth2_server.yaml
oauth2:
    resource: '@LeagueOAuth2ServerBundle/config/routes.php'
    type: php
    prefix: /oauth2
oauth2_openid_connect:
    resource: '@LeagueOAuth2ServerBundle/config/routes_openid_connect.php'
    type: php
    prefix: /oauth2
```

With the prefix `/oauth2` and the issuer `https://www.example.com/oauth2`, the discovery document is at
`https://www.example.com/oauth2/.well-known/openid-configuration`.

The bundle's own [authorization server metadata](authorization-server-metadata.md) (RFC 8414,
`/.well-known/oauth-authorization-server`) can be served next to it. Both documents list the scopes of OpenID Connect
when it is enabled; the discovery document above is the one OpenID Connect clients read.

Security: `/oauth2/authorize` and `/oauth2/logout` must be behind the firewall users sign in with (the same firewall
context), so that the end-session end point sees and ends the user's session. The token, userinfo, JWKS, discovery
and revocation end points need no firewall.

## The ID token and the claims

The claims are taken from the signed in user when the user authorizes the client, and kept with the grant (the
authorization code, then every access and refresh token) in `grant_cache_pool`. The ID token of a refresh keeps
`sub`, `auth_time` and the claims, without the `nonce`.

`DefaultClaimsProvider` gives:

- for a user that wraps an API user (`getAPIUser()`, as Exponential Platform users do): `sub` = SHA-256 of the
  content remote ID, `preferred_username` (login), `email`, `name` (content name), `given_name` and `family_name`
  (fields `first_name`, `last_name`), `updated_at`;
- for any other user: `sub` = HMAC-SHA-256 of the user identifier under `kernel.secret`, `preferred_username`, and
  `email`, `name`, `given_name`, `family_name` when the user class has `getEmail()`, `getName()`, `getFirstName()`,
  `getLastName()`.

`sub` is never the login or the e-mail address. Implement `ClaimsProviderInterface` for other claims and set
`claims_provider`.

## Signing keys

The first ID token (or the first request of the JWKS document) makes a key. The key set is stored by `key_store`, by
default `FileKeyStore`: `key_file`, encrypted with a key derived from the authorization server's `encryption_key`,
written atomically with the permissions 0600. In a cluster every node must read the same key set: share the file or
configure a `key_store` service.

```sh
bin/console league:oauth2-server:openid-keys            # list
bin/console league:oauth2-server:openid-keys --rotate   # new key; the old one stays published for key_grace_period
bin/console league:oauth2-server:openid-keys --purge    # remove keys whose grace period is over
```

## prompt, max_age and consent

- `prompt=none` without a signed in user: `error=login_required`; with a user whose request your
  `AuthorizationRequestResolveEvent` listener does not approve (or answers with a page): `error=consent_required`.
- `prompt=login`, `select_account` and `max_age`: when the sign-in is older than the request (or than `max_age`), the
  user is signed out of the session and the firewall shows the sign-in form; the sign-in that follows satisfies it.
  The time of the sign-in is taken from the `InteractiveLoginEvent`.
- The prompt values are in the request attribute `_oauth2_prompt` for your listener (`consent`: show your consent page).

## End session

`GET /logout?id_token_hint=...&post_logout_redirect_uri=...&state=...`: with an ID token of the signed in user the
user is signed out at once; otherwise the user confirms on a small page. `post_logout_redirect_uri` must be one of the
client's redirect URIs; any other address gets a 400 page and no redirect.

## Revocation

`POST /revoke` with `token` and the client's credentials: an access or refresh token of that client is revoked (a
refresh token together with its access token); the answer is 200 whether or not the token existed.
