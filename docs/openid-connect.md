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

## Installation on Exponential Platform 4.6 (Symfony 5.4)

The bundle needs PHP 8.2 or later (league/oauth2-server 9 needs lcobucci/jwt 5.6.2 or later). On the 4.6 line:

- The PSR-7 bridge of the Symfony 5.4 line is se7enxweb/psr-http-message-bridge 2.3.4 or later. It carries the fixes
  of CVE-2026-149647 and CVE-2026-149648 (since 2.3.2) and replaces symfony/psr-http-message-bridge, so the advisories
  of that package keep matching it. Composer blocks packages with security advisories by default: record the fork
  evidence for exactly these two advisories in the project's `composer.json`, as for the other fixed forks of the
  platform (2.3.3 is not to be used: it hid the advisories of the original package).

  ```json
  "config": {
      "policy": {"advisories": {"ignore-id": {
          "PKSA-q25n-5mw6-kn7b": "CVE-2026-149647 on symfony/psr-http-message-bridge: Fixed in se7enxweb/psr-http-message-bridge 2.3.2, which backports the upstream fix of Symfony 6.4.53 to the 2.3 line",
          "PKSA-ybnc-wbff-gtp5": "CVE-2026-149648 on symfony/psr-http-message-bridge: Fixed in se7enxweb/psr-http-message-bridge 2.3.2, which backports the upstream fix of Symfony 6.4.53 to the 2.3 line"
      }}},
      "audit": {"ignore": {
          "PKSA-q25n-5mw6-kn7b": "CVE-2026-149647 on symfony/psr-http-message-bridge: Fixed in se7enxweb/psr-http-message-bridge 2.3.2, which backports the upstream fix of Symfony 6.4.53 to the 2.3 line",
          "PKSA-ybnc-wbff-gtp5": "CVE-2026-149648 on symfony/psr-http-message-bridge: Fixed in se7enxweb/psr-http-message-bridge 2.3.2, which backports the upstream fix of Symfony 6.4.53 to the 2.3 line"
      }}
  }
  ```

  Add the entries to the lists the project already has (`config.policy.advisories.ignore-id` and `config.audit.ignore`).

- Drop the `se7enxweb/jwt` 4.3.1 pin of the 4.6 skeleton (it is there for PHP 7.4 to 8.1), then require the bundle and
  the bridge:

  ```bash
  composer remove --no-update se7enxweb/jwt
  composer require se7enxweb/oauth2-server-bundle:^4.6.0.2 se7enxweb/psr-http-message-bridge:^2.3.4
  ```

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
    resource: '@LeagueOAuth2ServerBundle/Resources/config/routes.php'
    type: php
    prefix: /oauth2
oauth2_openid_connect:
    resource: '@LeagueOAuth2ServerBundle/Resources/config/routes_openid_connect.php'
    type: php
    prefix: /oauth2
```

With the prefix `/oauth2` and the issuer `https://www.example.com/oauth2`, the discovery document is at
`https://www.example.com/oauth2/.well-known/openid-configuration`.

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
