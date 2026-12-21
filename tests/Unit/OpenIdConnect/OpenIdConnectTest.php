<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\Tests\Unit\OpenIdConnect;

use League\Bundle\OAuth2ServerBundle\OpenIdConnect\Jwt;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\OpenIdConnect;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\SigningKeys;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * ID tokens signed and verified (RS256, ES256), the key set (made on first use, rotated with the old key published for
 * the grace period, then removed), and the nonce, prompt and max_age rules and the claims of OpenID Connect.
 */
final class OpenIdConnectTest extends TestCase
{
    public const ISSUER = 'https://www.example.com';

    /** @var string|null the stored key set of self::keys() */
    private ?string $stored;

    /** @var int writes to the store */
    private int $writes = 0;

    protected function setUp(): void
    {
        if (!\extension_loaded('openssl')) {
            $this->markTestSkipped('no openssl');
        }
        $this->stored = null;
        $this->writes = 0;
    }

    private function keys(int $grace = 600, int $rotationDays = 0): SigningKeys
    {
        return new SigningKeys(
            fn (): ?string => $this->stored,
            function ($json): true {
                $this->stored = $json;
                ++$this->writes;

                return true;
            },
            $grace, $rotationDays);
    }

    public static function algorithmProvider(): array
    {
        return ['RS256' => [Jwt::RS256], 'ES256' => [Jwt::ES256]];
    }

    #[DataProvider('algorithmProvider')]
    public function testSignedTokenVerifiesAgainstTheKeySet(string $alg): void
    {
        $keys = $this->keys();
        $key = $keys->signingKey($alg, 1000);
        $claims = OpenIdConnect::idTokenClaims(self::ISSUER, 'client-a', ['sub' => 'abc'], 1000, 3600, 990, 'n-0S6_WzA2Mj', 'access');
        $token = Jwt::encode($claims, $key['pem'], $key['alg'], $key['kid']);

        $decoded = Jwt::decodeVerified($token, $keys->jwks(1000));
        $this->assertNotNull($decoded);
        $this->assertSame($alg, $decoded['header']['alg']);
        $this->assertSame($key['kid'], $decoded['header']['kid']);
        $this->assertSame($claims, $decoded['claims']);

        // the public key in the JWKS document is the one of the private key, under its RFC 7638 thumbprint
        $jwks = $keys->jwks(1000);
        $this->assertCount(1, $jwks['keys']);
        $this->assertSame($key['kid'], Jwt::thumbprint($jwks['keys'][0]));
        $this->assertArrayNotHasKey('d', $jwks['keys'][0], 'no private part in the JWKS document');
        $this->assertSame('sig', $jwks['keys'][0]['use']);

        // a changed payload or signature does not verify
        [$h, $p, $s] = explode('.', $token);
        $other = Jwt::base64UrlEncode(Jwt::json(['sub' => 'someone-else'] + $claims));
        $this->assertNull(Jwt::decodeVerified("$h.$other.$s", $jwks));
        $this->assertNull(Jwt::decodeVerified("$h.$p." . Jwt::base64UrlEncode(str_repeat("\1", 64)), $jwks));
        $this->assertNull(Jwt::decodeVerified("$h.$p", $jwks));
    }

    public function testEs256SignatureIsTheRawJwsForm(): void
    {
        $keys = $this->keys();
        $key = $keys->signingKey(Jwt::ES256, 1000);
        $token = Jwt::encode(['a' => 1], $key['pem'], $key['alg'], $key['kid']);
        $parts = explode('.', $token);
        $this->assertSame(64, \strlen(Jwt::base64UrlDecode($parts[2])));
        $this->assertSame('P-256', $keys->jwks(1000)['keys'][0]['crv']);
    }

    public function testNoneHmacAndForeignKeysAreRefused(): void
    {
        $keys = $this->keys();
        $key = $keys->signingKey(Jwt::RS256, 1000);
        $jwks = $keys->jwks(1000);
        $payload = Jwt::base64UrlEncode(Jwt::json(['sub' => 'x']));
        foreach (['none', 'HS256'] as $alg) {
            $header = Jwt::base64UrlEncode(Jwt::json(['alg' => $alg, 'kid' => $key['kid']]));
            $this->assertNull(Jwt::decodeVerified("$header.$payload.", $jwks), $alg);
            $this->assertNull(Jwt::decodeVerified("$header.$payload." . Jwt::base64UrlEncode(hash_hmac('sha256', "$header.$payload", 'k', true)), $jwks), $alg);
        }
        // a token of a key that is not in the set
        $foreign = Jwt::generatePrivateKey(Jwt::RS256);
        $this->assertNull(Jwt::decodeVerified(Jwt::encode(['sub' => 'x'], $foreign, 'RS256', $key['kid']), $jwks));
        // an ES256 header against an RS256 key
        $ec = Jwt::generatePrivateKey(Jwt::ES256);
        $this->assertNull(Jwt::decodeVerified(Jwt::encode(['sub' => 'x'], $ec, 'ES256', $key['kid']), $jwks));
        $this->assertNull(Jwt::decodeVerified(['not a token'], $jwks));
    }

    public function testTheFirstKeyIsMadeOnceAndKept(): void
    {
        $keys = $this->keys();
        $this->assertSame(['keys' => []], $keys->jwks(1000));
        $first = $keys->signingKey(Jwt::RS256, 1000);
        $again = $keys->signingKey(Jwt::RS256, 5000);
        $this->assertSame($first['kid'], $again['kid']);
        $this->assertSame(1, $this->writes);
        $this->assertSame(1000, $first['created']);
        $this->assertSame(0, $first['retired']);
    }

    public function testRotationKeepsTheOldKeyPublishedForTheGracePeriod(): void
    {
        $keys = $this->keys(600);
        $old = $keys->signingKey(Jwt::RS256, 1000);
        $token = Jwt::encode(['sub' => 'x', 'iss' => self::ISSUER, 'aud' => 'c'], $old['pem'], $old['alg'], $old['kid']);

        $new = $keys->rotate(Jwt::RS256, 2000);
        $this->assertNotSame($old['kid'], $new['kid']);
        $this->assertSame($new['kid'], $keys->signingKey(Jwt::RS256, 2001)['kid'], 'the new key signs');

        // within the grace period both are published, and a token of the old key still verifies
        $kids = array_column($keys->jwks(2599)['keys'], 'kid');
        $this->assertSame([$old['kid'], $new['kid']], $kids);
        $this->assertNotNull(Jwt::decodeVerified($token, $keys->jwks(2599)));

        // after it only the new one; purge removes the old one from the store
        $this->assertSame([$new['kid']], array_column($keys->jwks(2600)['keys'], 'kid'));
        $this->assertNull(Jwt::decodeVerified($token, $keys->jwks(2600)));
        $this->assertSame(0, $keys->purge(2599));
        $this->assertSame(1, $keys->purge(2600));
        $this->assertCount(1, $keys->keys());
    }

    public function testRotationOfOneAlgorithmLeavesTheOtherActive(): void
    {
        $keys = $this->keys();
        $rsa = $keys->signingKey(Jwt::RS256, 1000);
        $ec = $keys->signingKey(Jwt::ES256, 1000);
        $keys->rotate(Jwt::RS256, 1100);
        $this->assertSame($ec['kid'], $keys->signingKey(Jwt::ES256, 1200)['kid']);
        $this->assertNotSame($rsa['kid'], $keys->signingKey(Jwt::RS256, 1200)['kid']);
        $this->assertCount(3, $keys->jwks(1200)['keys']);
    }

    public function testKeyRotationDaysRotatesAnOldKeyOnUse(): void
    {
        $keys = $this->keys(600, 1);
        $first = $keys->signingKey(Jwt::RS256, 1000);
        $this->assertSame($first['kid'], $keys->signingKey(Jwt::RS256, 1000 + 86399)['kid']);
        $second = $keys->signingKey(Jwt::RS256, 1000 + 86400);
        $this->assertNotSame($first['kid'], $second['kid']);
        $this->assertCount(2, $keys->jwks(1000 + 86400)['keys']);
    }

    public function testAStoreThatCannotBeWrittenFails(): void
    {
        $keys = new SigningKeys(static fn (): null => null, static fn ($json): bool => false);
        $this->expectException(\RuntimeException::class);
        $keys->signingKey(Jwt::RS256);
    }

    public function testAGarbledStoreIsNoKeySet(): void
    {
        $this->stored = '{"keys":[{"kid":"x","alg":"none","pem":"-"},"text"]}';
        $this->assertSame([], $this->keys()->keys());
        $this->stored = 'not json';
        $this->assertSame([], $this->keys()->keys());
    }

    public function testJwkToPemRoundTrip(): void
    {
        foreach (Jwt::algorithms() as $alg) {
            $pem = Jwt::generatePrivateKey($alg);
            $jwk = Jwt::publicJwk($pem, $alg, 'k');
            $public = openssl_pkey_get_details(openssl_pkey_get_private($pem))['key'];
            $this->assertSame(trim($public), trim(Jwt::jwkToPem($jwk)), $alg);
        }
    }

    public function testIdTokenClaims(): void
    {
        $claims = OpenIdConnect::idTokenClaims(self::ISSUER, 'client-a', ['sub' => 'S', 'email' => 'a@example.com'],
            1000, 3600, 900, 'nonce-1', 'jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y');
        $this->assertSame(['iss' => self::ISSUER, 'sub' => 'S', 'aud' => 'client-a', 'exp' => 4600, 'iat' => 1000,
            'auth_time' => 900, 'nonce' => 'nonce-1', 'at_hash' => '77QmUPtjPfzWtF2AnpK9RQ',
            'email' => 'a@example.com'], $claims);
        // no auth_time, nonce or at_hash when there is none
        $claims = OpenIdConnect::idTokenClaims(self::ISSUER, 'c', ['sub' => 'S'], 1000, 3600);
        $this->assertSame(['iss', 'sub', 'aud', 'exp', 'iat'], array_keys($claims));
    }

    public function testUserClaimsFollowTheScope(): void
    {
        $values = ['sub' => 'S', 'name' => 'Ann Example', 'given_name' => 'Ann', 'family_name' => '', 'preferred_username' => 'ann',
            'updated_at' => 1700000000, 'email' => 'ann@example.com', 'email_verified' => true];
        $this->assertSame(['sub' => 'S'], OpenIdConnect::userClaims($values, ['openid']));
        $this->assertSame(['sub' => 'S', 'name' => 'Ann Example', 'given_name' => 'Ann', 'preferred_username' => 'ann', 'updated_at' => 1700000000],
            OpenIdConnect::userClaims($values, ['openid', 'profile']));
        $this->assertSame(['sub' => 'S', 'email' => 'ann@example.com', 'email_verified' => true],
            OpenIdConnect::userClaims($values, ['openid', 'email']));
    }

    public function testNoncePromptAndMaxAge(): void
    {
        $this->assertNull(OpenIdConnect::nonce(null));
        $this->assertSame('abc', OpenIdConnect::nonce('abc'));
        $this->assertSame([], OpenIdConnect::prompt(null));
        $this->assertSame(['login', 'consent'], OpenIdConnect::prompt('login consent login'));
        $this->assertNull(OpenIdConnect::maxAge(null));
        $this->assertSame(0, OpenIdConnect::maxAge('0'));
        foreach ([['nonce', str_repeat('n', 256)], ['prompt', 'none login'], ['prompt', 'whatever'],
            ['maxAge', '-1'], ['maxAge', '1e3'], ['nonce', ['x']]] as $case) {
            try {
                \call_user_func([OpenIdConnect::class, $case[0]], $case[1]);
                $this->fail($case[0] . ' accepted ' . json_encode($case[1]));
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testFreshLoginNeeded(): void
    {
        // nothing asked: never
        $this->assertFalse(OpenIdConnect::freshLoginNeeded([], null, null, 1000));
        // prompt=login: a sign-in before the request is too old, one after it is fresh
        $this->assertTrue(OpenIdConnect::freshLoginNeeded(['login'], null, 900, 1000, 1000));
        $this->assertFalse(OpenIdConnect::freshLoginNeeded(['login'], null, 1005, 1010, 1000));
        $this->assertTrue(OpenIdConnect::freshLoginNeeded(['select_account'], null, 900, 1000, 1000));
        // max_age
        $this->assertFalse(OpenIdConnect::freshLoginNeeded([], 300, 800, 1000));
        $this->assertTrue(OpenIdConnect::freshLoginNeeded([], 100, 800, 1000));
        // an unknown sign-in time is too old for either
        $this->assertTrue(OpenIdConnect::freshLoginNeeded([], 3600, null, 1000));
        $this->assertTrue(OpenIdConnect::freshLoginNeeded(['login'], null, null, 1000, 1000));
    }
}
