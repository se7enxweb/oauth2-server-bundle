<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\OpenIdConnect\Repository;

use League\Bundle\OAuth2ServerBundle\OpenIdConnect\GrantContext;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\GrantStore;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;

/**
 * Keeps the OpenID Connect data of the grant with every access token issued for it, for the userinfo end point.
 *
 * @author 7x <partners@se7enx.com>
 */
final class AccessTokenRepository implements AccessTokenRepositoryInterface
{
    /** @var AccessTokenRepositoryInterface */
    private $inner;

    /** @var GrantStore */
    private $store;

    /** @var GrantContext */
    private $context;

    public function __construct(AccessTokenRepositoryInterface $inner, GrantStore $store, GrantContext $context)
    {
        $this->inner = $inner;
        $this->store = $store;
        $this->context = $context;
    }

    public function getNewToken(ClientEntityInterface $clientEntity, array $scopes, ?string $userIdentifier = null): AccessTokenEntityInterface
    {
        return $this->inner->getNewToken($clientEntity, $scopes, $userIdentifier);
    }

    public function persistNewAccessToken(AccessTokenEntityInterface $accessTokenEntity): void
    {
        $this->inner->persistNewAccessToken($accessTokenEntity);
        $data = $this->context->get();
        if (null !== $data) {
            unset($data['nonce']);
            $this->store->save(GrantStore::ACCESS_TOKEN, $accessTokenEntity->getIdentifier(), $data, $accessTokenEntity->getExpiryDateTime());
        }
    }

    public function revokeAccessToken(string $tokenId): void
    {
        $this->inner->revokeAccessToken($tokenId);
    }

    public function isAccessTokenRevoked(string $tokenId): bool
    {
        return $this->inner->isAccessTokenRevoked($tokenId);
    }
}
