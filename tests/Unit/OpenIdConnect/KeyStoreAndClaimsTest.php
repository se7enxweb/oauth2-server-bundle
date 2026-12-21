<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\Tests\Unit\OpenIdConnect;

use League\Bundle\OAuth2ServerBundle\OpenIdConnect\DefaultClaimsProvider;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\FileKeyStore;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\GrantStore;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\SigningKeys;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Security\Core\User\InMemoryUser;
use Symfony\Component\Security\Core\User\UserInterface;

/**
 * The file key store (encrypted, readable only with the same secret), the default claims (an opaque sub) and the
 * grant store.
 */
final class KeyStoreAndClaimsTest extends TestCase
{
    public function testFileKeyStoreIsEncryptedAndKeepsTheKeySet(): void
    {
        $path = sys_get_temp_dir() . '/oidc-keys-' . bin2hex(random_bytes(6)) . '/keys.json';
        $store = new FileKeyStore($path, 'the encryption key');
        $this->assertNull($store->read());
        $keys = SigningKeys::fromStore($store);
        $key = $keys->signingKey('RS256');

        $this->assertStringNotContainsString('PRIVATE KEY', (string) file_get_contents($path));
        $this->assertSame(0600, fileperms($path) & 0777);
        $this->assertSame($key['kid'], SigningKeys::fromStore(new FileKeyStore($path, 'the encryption key'))->signingKey('RS256')['kid']);
        $this->assertNull((new FileKeyStore($path, 'another key'))->read());

        @unlink($path);
        @unlink($path . '.lock');
        @rmdir(\dirname($path));
    }

    public function testDefaultClaimsHaveAnOpaqueSub(): void
    {
        $user = new InMemoryUser('ann', 'secret');
        $claims = (new DefaultClaimsProvider('kernel secret', true))->getClaims($user);
        $this->assertSame('ann', $claims['preferred_username']);
        $this->assertSame(64, \strlen($claims['sub']));
        $this->assertStringNotContainsString('ann', $claims['sub']);
        $this->assertSame($claims['sub'], (new DefaultClaimsProvider('kernel secret'))->getClaims($user)['sub']);
        $this->assertNotSame($claims['sub'], (new DefaultClaimsProvider('other secret'))->getClaims($user)['sub']);
        $this->assertTrue($claims['email_verified']);
    }

    /**
     * Symfony 5.4 (Exponential Platform 4.6): a user without getUserIdentifier(), as the platform's security user is.
     *
     * @psalm-suppress MissingConstructor
     */
    public function testDefaultClaimsOfASymfony54UserWithoutGetUserIdentifier(): void
    {
        if ((new \ReflectionClass(UserInterface::class))->hasMethod('getUserIdentifier')) {
            $this->markTestSkipped('UserInterface requires getUserIdentifier() from Symfony 6 on');
        }
        $user = new class implements UserInterface {
            public function getRoles(): array
            {
                return ['ROLE_USER'];
            }

            public function getPassword(): ?string
            {
                return null;
            }

            public function getSalt(): ?string
            {
                return null;
            }

            public function eraseCredentials(): void
            {
            }

            public function getUsername(): string
            {
                return 'ann';
            }
        };
        $claims = (new DefaultClaimsProvider('kernel secret'))->getClaims($user);
        $this->assertSame('ann', $claims['preferred_username']);
        $this->assertSame(hash_hmac('sha256', 'oidc-sub:ann', 'kernel secret'), $claims['sub']);
    }

    public function testDefaultClaimsOfAnApiUser(): void
    {
        $info = (object) ['remoteId' => 'faaeb9be3bd98ed09f606fc16d144eca', 'name' => 'Ann Example', 'modificationDate' => new \DateTimeImmutable('@1700000000')];
        $apiUser = new class($info) {
            public $contentInfo;
            public $login = 'ann';
            public $email = 'ann@example.com';

            public function __construct(object $info)
            {
                $this->contentInfo = $info;
            }

            public function getFieldValue(string $identifier): ?object
            {
                return 'first_name' === $identifier ? (object) ['text' => 'Ann'] : null;
            }
        };
        $user = new class($apiUser) implements UserInterface {
            private $apiUser;

            public function __construct(object $apiUser)
            {
                $this->apiUser = $apiUser;
            }

            public function getAPIUser(): object
            {
                return $this->apiUser;
            }

            public function getRoles(): array
            {
                return ['ROLE_USER'];
            }

            public function getPassword(): ?string
            {
                return null;
            }

            public function getSalt(): ?string
            {
                return null;
            }

            public function eraseCredentials(): void
            {
            }

            public function getUsername(): string
            {
                return 'ann';
            }

            public function getUserIdentifier(): string
            {
                return 'ann';
            }
        };
        $claims = (new DefaultClaimsProvider('kernel secret'))->getClaims($user);
        $this->assertSame(hash('sha256', 'oidc-sub:faaeb9be3bd98ed09f606fc16d144eca'), $claims['sub']);
        $this->assertSame('Ann Example', $claims['name']);
        $this->assertSame('Ann', $claims['given_name']);
        $this->assertSame('ann@example.com', $claims['email']);
        $this->assertSame(1700000000, $claims['updated_at']);
    }

    public function testGrantStore(): void
    {
        $store = new GrantStore(new ArrayAdapter());
        $this->assertNull($store->get(GrantStore::CODE, 'c1'));
        $store->save(GrantStore::CODE, 'c1', ['nonce' => 'n'], new \DateTimeImmutable('+1 minute'));
        $this->assertSame(['nonce' => 'n'], $store->get(GrantStore::CODE, 'c1'));
        $this->assertNull($store->get(GrantStore::ACCESS_TOKEN, 'c1'));
    }
}
