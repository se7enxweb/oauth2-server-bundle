<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\OpenIdConnect;

/**
 * Makes and signs ID tokens with the active key of the configured algorithm.
 *
 * @author 7x <partners@se7enx.com>
 */
final class IdTokenIssuer
{
    /** @var string */
    private $issuer;

    /** @var string */
    private $algorithm;

    /** @var int */
    private $ttl;

    /** @var SigningKeys */
    private $keys;

    public function __construct(string $issuer, string $algorithm, int $ttl, SigningKeys $keys)
    {
        $this->issuer = rtrim($issuer, '/');
        $this->algorithm = $algorithm;
        $this->ttl = $ttl;
        $this->keys = $keys;
    }

    public function getIssuer(): string
    {
        return $this->issuer;
    }

    public function getAlgorithm(): string
    {
        return $this->algorithm;
    }

    public function getKeys(): SigningKeys
    {
        return $this->keys;
    }

    /**
     * @param array<string, mixed> $userClaims all claims of the user (ClaimsProviderInterface)
     * @param string[] $scopes the granted scopes
     */
    public function issue(string $clientId, array $userClaims, array $scopes, ?int $authTime, ?string $nonce, ?string $accessToken, ?int $now = null): string
    {
        $now = $now ?? time();
        $key = $this->keys->signingKey($this->algorithm, $now);
        $claims = OpenIdConnect::idTokenClaims($this->issuer, $clientId, OpenIdConnect::userClaims($userClaims, $scopes), $now, $this->ttl, $authTime, $nonce, $accessToken);

        return Jwt::encode($claims, $key['pem'], $key['alg'], $key['kid']);
    }
}
