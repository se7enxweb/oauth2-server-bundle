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
 * @author 7x <partners@se7enx.com>
 */
final class SigningKeys
{
    /** Default seconds a retired key stays published */
    public const DEFAULT_GRACE = 604800;

    /** @var callable */
    private $read;

    /** @var callable */
    private $write;

    /** @var int */
    private $grace;

    /** @var int days after which the active key is rotated when it is used, 0 = only by command */
    private $rotationDays;

    /**
     * @param callable $read () => string|null, the stored key set (KeyStoreInterface::read)
     * @param callable $write (string $json) => bool (KeyStoreInterface::write)
     * @param int $grace seconds a retired key stays published
     * @param int $rotationDays
     */
    public function __construct($read, $write, $grace = self::DEFAULT_GRACE, $rotationDays = 0)
    {
        $this->read = $read;
        $this->write = $write;
        $this->grace = max(0, (int) $grace);
        $this->rotationDays = max(0, (int) $rotationDays);
    }

    /**
     * The key set of a key store.
     */
    public static function fromStore(KeyStoreInterface $store, int $grace = self::DEFAULT_GRACE, int $rotationDays = 0): self
    {
        return new self([$store, 'read'], [$store, 'write'], $grace, $rotationDays);
    }

    /**
     * The stored keys, oldest first: array( kid, alg, created, retired (0 while active), pem ).
     *
     * @return array[]
     */
    public function keys()
    {
        $json = \call_user_func($this->read);
        $set = \is_string($json) ? json_decode($json, true) : null;
        $keys = [];
        if (\is_array($set) && isset($set['keys']) && \is_array($set['keys'])) {
            foreach ($set['keys'] as $key) {
                if (\is_array($key) && isset($key['kid'], $key['alg'], $key['pem']) && \in_array($key['alg'], Jwt::algorithms(), true)) {
                    $keys[] = ['kid' => (string) $key['kid'], 'alg' => (string) $key['alg'],
                        'created' => isset($key['created']) ? (int) $key['created'] : 0,
                        'retired' => isset($key['retired']) ? (int) $key['retired'] : 0,
                        'pem' => (string) $key['pem']];
                }
            }
        }

        return $keys;
    }

    /**
     * The active key of $alg, made when there is none (and rotated when KeyRotationDays is over).
     *
     * @param string $alg
     * @param int|null $now
     *
     * @return array the key, as keys() lists it
     *
     * @throws \RuntimeException when no key can be made or stored
     */
    public function signingKey($alg, $now = null)
    {
        $now = null === $now ? time() : (int) $now;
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
     * @param string $alg
     * @param int|null $now
     *
     * @return array the new key
     *
     * @throws \RuntimeException
     */
    public function rotate($alg, $now = null)
    {
        $now = null === $now ? time() : (int) $now;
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
     * Removes the keys whose grace period is over.
     *
     * @param int|null $now
     *
     * @return int the keys removed
     */
    public function purge($now = null)
    {
        $now = null === $now ? time() : (int) $now;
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
     * @param int|null $now
     *
     * @return array array( 'keys' => array( jwk, ... ) )
     */
    public function jwks($now = null)
    {
        $now = null === $now ? time() : (int) $now;
        $jwks = [];
        foreach ($this->withoutExpired($this->keys(), $now) as $key) {
            $jwk = Jwt::publicJwk($key['pem'], $key['alg'], $key['kid']);
            if (null !== $jwk) {
                $jwks[] = $jwk;
            }
        }

        return ['keys' => $jwks];
    }

    /** @return int seconds a retired key stays published */
    public function grace()
    {
        return $this->grace;
    }

    private function activeKey(array $keys, $alg)
    {
        $active = null;
        foreach ($keys as $key) {
            if ($key['alg'] === $alg && 0 === $key['retired'] && (null === $active || $key['created'] >= $active['created'])) {
                $active = $key;
            }
        }

        return $active;
    }

    private function withoutExpired(array $keys, $now)
    {
        $kept = [];
        foreach ($keys as $key) {
            if (0 === $key['retired'] || $key['retired'] + $this->grace > $now) {
                $kept[] = $key;
            }
        }

        return $kept;
    }

    private function store(array $keys)
    {
        return (bool) \call_user_func($this->write, Jwt::json(['version' => 1, 'keys' => array_values($keys)]));
    }
}
