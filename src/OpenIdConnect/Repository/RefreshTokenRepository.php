<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\OpenIdConnect\Repository;

use League\Bundle\OAuth2ServerBundle\OpenIdConnect\GrantContext;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\GrantStore;
use League\OAuth2\Server\Entities\RefreshTokenEntityInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;

/**
 * Keeps the OpenID Connect data of the grant with its refresh token, and loads it when the token end point checks a
 * refresh token, so the ID token of a refresh keeps sub, auth_time and the claims (never the nonce).
 *
 * @author 7x <partners@se7enx.com>
 */
final class RefreshTokenRepository implements RefreshTokenRepositoryInterface
{
    /** @var RefreshTokenRepositoryInterface */
    private $inner;

    /** @var GrantStore */
    private $store;

    /** @var GrantContext */
    private $context;

    public function __construct(RefreshTokenRepositoryInterface $inner, GrantStore $store, GrantContext $context)
    {
        $this->inner = $inner;
        $this->store = $store;
        $this->context = $context;
    }

    public function getNewRefreshToken(): ?RefreshTokenEntityInterface
    {
        return $this->inner->getNewRefreshToken();
    }

    public function persistNewRefreshToken(RefreshTokenEntityInterface $refreshTokenEntity): void
    {
        $this->inner->persistNewRefreshToken($refreshTokenEntity);
        $data = $this->context->get();
        if (null !== $data) {
            unset($data['nonce']);
            $this->store->save(GrantStore::REFRESH_TOKEN, $refreshTokenEntity->getIdentifier(), $data, $refreshTokenEntity->getExpiryDateTime());
        }
    }

    public function revokeRefreshToken(string $tokenId): void
    {
        $this->inner->revokeRefreshToken($tokenId);
    }

    public function isRefreshTokenRevoked(string $tokenId): bool
    {
        $revoked = $this->inner->isRefreshTokenRevoked($tokenId);
        if (!$revoked) {
            $data = $this->store->get(GrantStore::REFRESH_TOKEN, $tokenId);
            $this->context->set(null === $data ? null : ['grant' => 'refresh_token'] + $data);
        }

        return $revoked;
    }
}
