<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\OpenIdConnect;

/**
 * The rules of OpenID Connect Core 1.0 that need no framework: scopes, nonce, prompt and max_age, the claims a scope
 * releases, the claims of an ID token and at_hash.
 *
 * @author 7x <partners@se7enx.com>
 */
final class OpenIdConnect
{
    public const SCOPE_OPENID = 'openid';
    public const SCOPE_PROFILE = 'profile';
    public const SCOPE_EMAIL = 'email';

    /** The longest nonce accepted */
    public const NONCE_MAX_LENGTH = 255;

    /** The session attribute with the time the user signed in */
    public const AUTH_TIME_SESSION_KEY = '_league_oauth2_server.oidc_auth_time';

    /** The session attribute with the requests that asked for a fresh sign-in */
    public const LOGIN_REQUESTS_SESSION_KEY = '_league_oauth2_server.oidc_login_requests';

    /**
     * @return string[]
     */
    public static function supportedScopes(): array
    {
        return [self::SCOPE_OPENID, self::SCOPE_PROFILE, self::SCOPE_EMAIL];
    }

    /**
     * @param string[] $scopes
     */
    public static function hasScope(array $scopes, string $scope): bool
    {
        return \in_array($scope, $scopes, true);
    }

    /**
     * The nonce of an authorization request; null when there is none.
     *
     * @throws \InvalidArgumentException when it is too long or not text
     */
    public static function nonce(mixed $nonce): ?string
    {
        if (null === $nonce || '' === $nonce) {
            return null;
        }
        if (!\is_string($nonce) || \strlen($nonce) > self::NONCE_MAX_LENGTH) {
            throw new \InvalidArgumentException(\sprintf('nonce must be text of at most %d characters', self::NONCE_MAX_LENGTH));
        }

        return $nonce;
    }

    /**
     * The values of a prompt parameter (OpenID Connect Core, section 3.1.2.1).
     *
     * @return string[]
     *
     * @throws \InvalidArgumentException for an unknown value, or none together with another one
     */
    public static function prompt(mixed $prompt): array
    {
        if (null === $prompt || '' === $prompt) {
            return [];
        }
        if (!\is_string($prompt)) {
            throw new \InvalidArgumentException('prompt must be text');
        }
        $split = preg_split('/[ ]+/', trim($prompt), -1, \PREG_SPLIT_NO_EMPTY);
        $values = array_values(array_unique(false === $split ? [] : $split));
        foreach ($values as $value) {
            if (!\in_array($value, ['none', 'login', 'consent', 'select_account'], true)) {
                throw new \InvalidArgumentException('unsupported prompt value ' . $value);
            }
        }
        if (\in_array('none', $values, true) && \count($values) > 1) {
            throw new \InvalidArgumentException('prompt=none cannot be combined with another value');
        }

        return $values;
    }

    /**
     * The max_age parameter in seconds; null when there is none.
     *
     * @throws \InvalidArgumentException
     */
    public static function maxAge(mixed $maxAge): ?int
    {
        if (null === $maxAge || '' === $maxAge) {
            return null;
        }
        if (!\is_string($maxAge) || !preg_match('/^\d{1,10}$/', $maxAge)) {
            throw new \InvalidArgumentException('max_age must be a number of seconds');
        }

        return (int) $maxAge;
    }

    /**
     * Whether the sign-in is too old for the request: prompt=login or select_account ask for a sign-in after the
     * request ($requestedAt), max_age for one at most that many seconds old. An unknown sign-in time is too old.
     *
     * @param string[] $prompt
     */
    public static function freshLoginNeeded(array $prompt, ?int $maxAge, ?int $authTime, int $now, ?int $requestedAt = null): bool
    {
        $fresh = \in_array('login', $prompt, true) || \in_array('select_account', $prompt, true);
        if (!$fresh && null === $maxAge) {
            return false;
        }
        if (null === $authTime || $authTime <= 0) {
            return true;
        }
        if (null !== $maxAge && $now - $authTime > $maxAge) {
            return true;
        }

        return $fresh && (null === $requestedAt || $authTime < $requestedAt);
    }

    /**
     * The left half of the SHA-256 of the access token (at_hash, OpenID Connect Core, section 3.1.3.6).
     */
    public static function accessTokenHash(string $accessToken): string
    {
        return Jwt::base64UrlEncode(substr(hash('sha256', $accessToken, true), 0, 16));
    }

    /**
     * The claims a scope releases (OpenID Connect Core, section 5.4); sub always.
     *
     * @param array<string, mixed> $values sub, name, given_name, family_name, preferred_username, updated_at, email, email_verified
     * @param string[] $scopes
     *
     * @return array<string, mixed>
     */
    public static function userClaims(array $values, array $scopes): array
    {
        $claims = ['sub' => (string) $values['sub']];
        if (self::hasScope($scopes, self::SCOPE_PROFILE)) {
            foreach (['name', 'given_name', 'family_name', 'preferred_username'] as $name) {
                if (isset($values[$name]) && \is_string($values[$name]) && '' !== $values[$name]) {
                    $claims[$name] = $values[$name];
                }
            }
            if (!empty($values['updated_at'])) {
                $claims['updated_at'] = (int) $values['updated_at'];
            }
        }
        if (self::hasScope($scopes, self::SCOPE_EMAIL) && isset($values['email']) && \is_string($values['email']) && '' !== $values['email']) {
            $claims['email'] = $values['email'];
            $claims['email_verified'] = !empty($values['email_verified']);
        }

        return $claims;
    }

    /**
     * The claims of an ID token (OpenID Connect Core, section 2).
     *
     * @param array<string, mixed> $userClaims self::userClaims()
     *
     * @return array<string, mixed>
     */
    public static function idTokenClaims(string $issuer, string $clientId, array $userClaims, int $now, int $ttl, ?int $authTime = null, ?string $nonce = null, ?string $accessToken = null): array
    {
        $claims = ['iss' => $issuer, 'sub' => (string) $userClaims['sub'], 'aud' => $clientId, 'exp' => $now + max(60, $ttl), 'iat' => $now];
        if (null !== $authTime && $authTime > 0) {
            $claims['auth_time'] = $authTime;
        }
        if (null !== $nonce && '' !== $nonce) {
            $claims['nonce'] = $nonce;
        }
        if (null !== $accessToken && '' !== $accessToken) {
            $claims['at_hash'] = self::accessTokenHash($accessToken);
        }
        unset($userClaims['sub']);

        return $claims + $userClaims;
    }

    /**
     * The client an ID token was issued to: its aud, or azp / the first of a list.
     *
     * @param array<string, mixed> $claims
     */
    public static function audience(array $claims): ?string
    {
        if (isset($claims['aud']) && \is_array($claims['aud'])) {
            $list = $claims['aud'];
            $audience = self::string($claims['azp'] ?? null) ?? ([] === $list ? null : self::string(reset($list)));
        } else {
            $audience = self::string($claims['aud'] ?? null);
        }

        return null !== $audience && '' !== $audience ? $audience : null;
    }

    /**
     * The user's claims kept with a grant (GrantStore), null when they have no sub.
     *
     * @param array<string, mixed> $grant
     *
     * @return array<string, mixed>|null
     */
    public static function grantClaims(array $grant): ?array
    {
        $claims = Jwt::object($grant['claims'] ?? null);

        return null !== $claims && \is_string($claims['sub'] ?? null) && '' !== $claims['sub'] ? $claims : null;
    }

    /**
     * The strings of a list (scopes), anything else left out.
     *
     * @return list<string>
     */
    public static function strings(mixed $values): array
    {
        $strings = [];
        if (\is_array($values)) {
            /** @var mixed $value */
            foreach ($values as $value) {
                if (\is_string($value)) {
                    $strings[] = $value;
                }
            }
        }

        return $strings;
    }

    /**
     * A value that must be text: the text, null for anything else.
     */
    public static function string(mixed $value): ?string
    {
        return \is_string($value) ? $value : null;
    }

    /**
     * A value that must be an integer: the integer, null for anything else.
     */
    public static function int(mixed $value): ?int
    {
        return \is_int($value) ? $value : null;
    }
}
