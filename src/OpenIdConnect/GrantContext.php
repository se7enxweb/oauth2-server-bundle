<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\OpenIdConnect;

use Symfony\Contracts\Service\ResetInterface;

/**
 * The OpenID Connect data of the grant the token end point is answering in this request: loaded when league checks
 * the authorization code or the refresh token (before any token is issued), stored with the new tokens, put into the
 * ID token of the response.
 *
 * @author 7x <partners@se7enx.com>
 */
final class GrantContext implements ResetInterface
{
    /** @var array<string, mixed>|null */
    private ?array $data = null;

    /**
     * @param array<string, mixed>|null $data
     */
    public function set(?array $data): void
    {
        $this->data = $data;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function get(): ?array
    {
        return $this->data;
    }

    public function reset(): void
    {
        $this->data = null;
    }
}
