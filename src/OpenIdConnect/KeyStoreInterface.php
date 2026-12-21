<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\OpenIdConnect;

/**
 * Where the signing key set (a JSON document with private keys) is kept. Every node of a cluster must read the same
 * store: implement this interface with a shared storage and set league_oauth2_server.openid_connect.key_store.
 *
 * @author 7x <partners@se7enx.com>
 */
interface KeyStoreInterface
{
    /**
     * The stored key set, null when there is none.
     */
    public function read(): ?string;

    /**
     * Stores the key set; false when it cannot be stored.
     */
    public function write(string $json): bool;
}
