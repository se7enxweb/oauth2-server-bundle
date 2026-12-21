<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\OpenIdConnect;

use Psr\Cache\CacheItemPoolInterface;

/**
 * What OpenID Connect keeps with a grant: the nonce of the authorization request, the time the user signed in and the
 * user's claims, by authorization code, access token and refresh token identifier, in a PSR-6 cache pool, each entry
 * as long as its token lives. A lost entry costs the ID token of a refresh its auth_time and claims, never a token.
 *
 * @author 7x <partners@se7enx.com>
 */
final class GrantStore
{
    public const CODE = 'code';
    public const ACCESS_TOKEN = 'access';
    public const REFRESH_TOKEN = 'refresh';

    /** @var CacheItemPoolInterface */
    private $pool;

    public function __construct(CacheItemPoolInterface $pool)
    {
        $this->pool = $pool;
    }

    /**
     * @param array<string, mixed> $data
     */
    public function save(string $kind, string $identifier, array $data, ?\DateTimeInterface $expiresAt): void
    {
        $item = $this->pool->getItem(self::key($kind, $identifier));
        $item->set($data);
        $item->expiresAt($expiresAt);
        $this->pool->save($item);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function get(string $kind, string $identifier): ?array
    {
        $item = $this->pool->getItem(self::key($kind, $identifier));
        $value = $item->isHit() ? $item->get() : null;

        return \is_array($value) ? $value : null;
    }

    private static function key(string $kind, string $identifier): string
    {
        return 'league_oauth2_oidc_' . $kind . '_' . hash('sha256', $identifier);
    }
}
