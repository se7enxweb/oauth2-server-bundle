<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\OpenIdConnect;

/**
 * The keys ID tokens are signed with, and the JWKS document that publishes their public halves.
 *
 * The key set is one JSON document in a KeyStoreInterface (by default FileKeyStore: a file below var/, encrypted with
 * the bundle's encryption key). The first ID token makes the first key; rotate() (the console command
 * league:oauth2-server:openid-keys --rotate, or key_rotation_days) makes a new one and retires the old one, which
 * stays in the JWKS document for the grace period so tokens signed before still verify; after that it is removed.
 *
 * A key is array{kid: string, alg: string, created: int, retired: int, pem: string} (retired is 0 while it is active).
 *
 * @author 7x <partners@se7enx.com>
 */
final class SigningKeys
{
    /** Default seconds a retired key stays published */
    public const DEFAULT_GRACE = 604800;

    /** @var callable(): (string|null) */
    private $read;

    /** @var callable(string): bool */
    private $write;

    private readonly int $grace;

    /** days after which the active key is rotated when it is used, 0 = only by command */
    private readonly int $rotationDays;

    /**
     * @param callable(): (string|null) $read the stored key set (KeyStoreInterface::read)
     * @param callable(string): bool $write (KeyStoreInterface::write)
     * @param int $grace seconds a retired key stays published
     */
    public function __construct(callable $read, callable $write, int $grace = self::DEFAULT_GRACE, int $rotationDays = 0)
    {
        $this->read = $read;
        $this->write = $write;
        $this->grace = max(0, $grace);
        $this->rotationDays = max(0, $rotationDays);
    }

    /**
     * The key set of a key store.
     */
    public static function fromStore(KeyStoreInterface $store, int $grace = self::DEFAULT_GRACE, int $rotationDays = 0): self
    {
        return new self($store->read(...), $store->write(...), $grace, $rotationDays);
    }

    /**
     * The stored keys, oldest first.
     *
     * @return list<array{kid: string, alg: string, created: int, retired: int, pem: string}>
     */
    public function keys(): array
    {
        $json = ($this->read)();
        $set = \is_string($json) ? Jwt::object(json_decode($json, true)) : null;
        $keys = [];
        if (null !== $set && isset($set['keys']) && \is_array($set['keys'])) {
            /** @var mixed $key */
            foreach ($set['keys'] as $key) {
                if (\is_array($key) && isset($key['kid'], $key['alg'], $key['pem']) && \is_string($key['kid']) && \is_string($key['alg'])
                    && \is_string($key['pem']) && \in_array($key['alg'], Jwt::algorithms(), true)) {
                    $keys[] = [
                        'kid' => $key['kid'],
                        'alg' => $key['alg'],
                        'created' => isset($key['created']) && \is_int($key['created']) ? $key['created'] : 0,
                        'retired' => isset($key['retired']) && \is_int($key['retired']) ? $key['retired'] : 0,
                        'pem' => $key['pem'],
                    ];
                }
            }
        }

        return $keys;
    }

    /**
     * The active key of $alg, made when there is none (and rotated when key_rotation_days is over).
     *
     * @return array{kid: string, alg: string, created: int, retired: int, pem: string}
     *
     * @throws \RuntimeException when no key can be made or stored
     */
    public function signingKey(string $alg, ?int $now = null): array
    {
        $now ??= time();
        $active = $this->activeKey($this->keys(), $alg);
        if (null !== $active && (0 === $this->rotationDays || $active['created'] + $this->rotationDays * 86400 > $now)) {
            return $active;
        }
        $this->rotate($alg, $now);
        // read back what is stored: of two processes that made a key at the same moment, both sign with the one kept
        $active = $this->activeKey($this->keys(), $alg);
        if (null === $active) {
            throw new \RuntimeException('OpenID Connect: no signing key could be stored (see league_oauth2_server.openid_connect.key_store)');
        }

        return $active;
    }

    /**
     * Makes a new key of $alg and retires the active one of the same algorithm; keys retired longer than the grace
     * period ago are removed.
     *
     * @return array{kid: string, alg: string, created: int, retired: int, pem: string}
     *
     * @throws \RuntimeException
     */
    public function rotate(string $alg, ?int $now = null): array
    {
        $now ??= time();
        $pem = Jwt::generatePrivateKey($alg);
        $jwk = Jwt::publicJwk($pem, $alg, '');
        if (null === $jwk) {
            throw new \RuntimeException('OpenID Connect: the new key cannot be read');
        }
        $new = ['kid' => Jwt::thumbprint($jwk), 'alg' => $alg, 'created' => $now, 'retired' => 0, 'pem' => $pem];
        $keys = [];
        foreach ($this->keys() as $key) {
            if ($key['alg'] === $alg && 0 === $key['retired']) {
                $key['retired'] = $now;
            }
            $keys[] = $key;
        }
        $keys[] = $new;
        if (!$this->store($this->withoutExpired($keys, $now))) {
            throw new \RuntimeException('OpenID Connect: the signing keys cannot be stored (see league_oauth2_server.openid_connect.key_store)');
        }

        return $new;
    }

    /**
     * Removes the keys whose grace period is over; returns how many.
     */
    public function purge(?int $now = null): int
    {
        $now ??= time();
        $keys = $this->keys();
        $kept = $this->withoutExpired($keys, $now);
        if (\count($kept) !== \count($keys)) {
            $this->store($kept);
        }

        return \count($keys) - \count($kept);
    }

    /**
     * The JWKS document (RFC 7517, section 5): the public keys that are active or still in their grace period.
     *
     * @return array{keys: list<array<string, string>>}
     */
    public function jwks(?int $now = null): array
    {
        $now ??= time();
        $jwks = [];
        foreach ($this->withoutExpired($this->keys(), $now) as $key) {
            $jwk = Jwt::publicJwk($key['pem'], $key['alg'], $key['kid']);
            if (null !== $jwk) {
                $jwks[] = $jwk;
            }
        }

        return ['keys' => $jwks];
    }

    /**
     * Seconds a retired key stays published.
     */
    public function grace(): int
    {
        return $this->grace;
    }

    /**
     * @param list<array{kid: string, alg: string, created: int, retired: int, pem: string}> $keys
     *
     * @return array{kid: string, alg: string, created: int, retired: int, pem: string}|null
     */
    private function activeKey(array $keys, string $alg): ?array
    {
        $active = null;
        foreach ($keys as $key) {
            if ($key['alg'] === $alg && 0 === $key['retired'] && (null === $active || $key['created'] >= $active['created'])) {
                $active = $key;
            }
        }

        return $active;
    }

    /**
     * @param list<array{kid: string, alg: string, created: int, retired: int, pem: string}> $keys
     *
     * @return list<array{kid: string, alg: string, created: int, retired: int, pem: string}>
     */
    private function withoutExpired(array $keys, int $now): array
    {
        $kept = [];
        foreach ($keys as $key) {
            if (0 === $key['retired'] || $key['retired'] + $this->grace > $now) {
                $kept[] = $key;
            }
        }

        return $kept;
    }

    /**
     * @param list<array{kid: string, alg: string, created: int, retired: int, pem: string}> $keys
     */
    private function store(array $keys): bool
    {
        return ($this->write)(Jwt::json(['version' => 1, 'keys' => $keys]));
    }
}
