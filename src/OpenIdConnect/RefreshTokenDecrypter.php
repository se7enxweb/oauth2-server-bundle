<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\OpenIdConnect;

use League\OAuth2\Server\CryptTrait;

/**
 * Reads a refresh token as league issues it (encrypted with the authorization server's encryption key), for token
 * revocation. The key is set by EncryptionKeyPass, as for the authorization server.
 *
 * @author 7x <partners@se7enx.com>
 */
final class RefreshTokenDecrypter
{
    use CryptTrait;

    /**
     * @return array<string, mixed>|null refresh_token_id, access_token_id, client_id, expire_time ...; null when it is none
     */
    public function payload(string $token): ?array
    {
        try {
            $data = Jwt::object(json_decode($this->decrypt($token), true));
        } catch (\Throwable $e) {
            return null;
        }

        return null !== $data && isset($data['refresh_token_id'], $data['client_id']) ? $data : null;
    }
}
