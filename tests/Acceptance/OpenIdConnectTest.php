<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\Tests\Acceptance;

use League\Bundle\OAuth2ServerBundle\Event\AuthorizationRequestResolveEvent;
use League\Bundle\OAuth2ServerBundle\Manager\AccessTokenManagerInterface;
use League\Bundle\OAuth2ServerBundle\Manager\AuthorizationCodeManagerInterface;
use League\Bundle\OAuth2ServerBundle\Manager\ClientManagerInterface;
use League\Bundle\OAuth2ServerBundle\Manager\DeviceCodeManagerInterface;
use League\Bundle\OAuth2ServerBundle\Manager\RefreshTokenManagerInterface;
use League\Bundle\OAuth2ServerBundle\Manager\ScopeManagerInterface;
use League\Bundle\OAuth2ServerBundle\Model\Client;
use League\Bundle\OAuth2ServerBundle\OAuth2Events;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\Jwt;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\OpenIdConnect;
use League\Bundle\OAuth2ServerBundle\Tests\Fixtures\FixtureFactory;
use League\Bundle\OAuth2ServerBundle\ValueObject\RedirectUri;
use League\Bundle\OAuth2ServerBundle\ValueObject\Scope;
use Symfony\Component\Clock\NativeClock;

/**
 * OpenID Connect end to end in the test kernel: discovery, sign-in with the scope openid and a nonce, the ID token
 * (verified against the JWKS document), userinfo, refresh, revocation, prompt=none and end session.
 */
final class OpenIdConnectTest extends AbstractAcceptanceTestCase
{
    private const REDIRECT_URI = 'https://rp.example.org/callback';
    private const CLIENT = 'oidc_client';

    protected function setUp(): void
    {
        parent::setUp();
        // one kernel for every request of a test: the database is in memory
        $this->client->disableReboot();

        FixtureFactory::initializeFixtures(
            $this->client->getContainer()->get(ScopeManagerInterface::class),
            $this->client->getContainer()->get(ClientManagerInterface::class),
            $this->client->getContainer()->get(AccessTokenManagerInterface::class),
            $this->client->getContainer()->get(RefreshTokenManagerInterface::class),
            $this->client->getContainer()->get(AuthorizationCodeManagerInterface::class),
            $this->client->getContainer()->get(DeviceCodeManagerInterface::class),
            new NativeClock(),
        );
        // a client with the scopes of OpenID Connect (a client saved without scopes gets the default scopes)
        $this->client->getContainer()->get(ClientManagerInterface::class)->save(
            (new Client('OpenID Connect client', self::CLIENT, '$2y$13$C5G/H.dXzMuOfnV4qC4C1.SBvEf2jcUYXE.xNneP4bSKY6ccDkPWe')) // 'secret'
                ->setRedirectUris(new RedirectUri(self::REDIRECT_URI))
                ->setScopes(new Scope('openid'), new Scope('profile'), new Scope('email'))
        );
    }

    private function loginUser(): void
    {
        $userProvider = static::getContainer()->get('security.user_providers');
        $user = method_exists($userProvider, 'loadUserByIdentifier') ? $userProvider->loadUserByIdentifier(FixtureFactory::FIXTURE_USER) : $userProvider->loadUserByUsername(FixtureFactory::FIXTURE_USER);
        $this->client->loginUser($user, 'authorization');
    }

    private function approve(): void
    {
        $this->client->getContainer()->get('event_dispatcher')->addListener(OAuth2Events::AUTHORIZATION_REQUEST_RESOLVE, static function (AuthorizationRequestResolveEvent $event): void {
            $event->resolveAuthorization(AuthorizationRequestResolveEvent::AUTHORIZATION_APPROVED);
        });
    }

    /**
     * @return array<string, mixed>
     */
    private function json(): array
    {
        $content = (string) $this->client->getResponse()->getContent();
        $data = json_decode($content, true);
        $this->assertIsArray($data, $this->client->getResponse()->getStatusCode() . ' ' . substr($content, 0, 2000));

        return $data;
    }

    /**
     * @return array<string, string>
     */
    private function redirectQuery(): array
    {
        $response = $this->client->getResponse();
        $this->assertSame(302, $response->getStatusCode(), (string) $response->getContent());
        $query = [];
        parse_str((string) parse_url((string) $response->headers->get('Location'), \PHP_URL_QUERY), $query);

        return $query;
    }

    public function testDiscoveryAndJwks(): void
    {
        $this->client->request('GET', '/.well-known/openid-configuration');
        $document = $this->json();
        $this->assertSame('https://example.com', $document['issuer']);
        $this->assertSame('https://example.com/authorize', $document['authorization_endpoint']);
        $this->assertSame('https://example.com/token', $document['token_endpoint']);
        $this->assertSame('https://example.com/userinfo', $document['userinfo_endpoint']);
        $this->assertSame('https://example.com/jwks', $document['jwks_uri']);
        $this->assertSame('https://example.com/logout', $document['end_session_endpoint']);
        $this->assertSame('https://example.com/revoke', $document['revocation_endpoint']);
        $this->assertContains('openid', $document['scopes_supported']);
        $this->assertSame(['RS256'], $document['id_token_signing_alg_values_supported']);

        $this->client->request('GET', '/jwks');
        $jwks = $this->json();
        $this->assertCount(1, $jwks['keys']);
        $this->assertArrayNotHasKey('d', $jwks['keys'][0]);
    }

    public function testCodeFlowWithIdTokenUserinfoRefreshRevocationAndLogout(): void
    {
        $this->approve();
        $this->loginUser();
        $this->client->request('GET', '/authorize', [
            'client_id' => self::CLIENT,
            'response_type' => 'code',
            'scope' => 'openid profile email',
            'state' => 's1',
            'nonce' => 'n-0S6_WzA2Mj',
            'redirect_uri' => self::REDIRECT_URI,
        ]);
        $query = $this->redirectQuery();
        $this->assertArrayHasKey('code', $query, (string) json_encode($query));
        $this->assertSame('s1', $query['state']);

        $this->client->request('POST', '/token', [
            'client_id' => self::CLIENT,
            'client_secret' => 'secret',
            'grant_type' => 'authorization_code',
            'redirect_uri' => self::REDIRECT_URI,
            'code' => $query['code'],
        ]);
        $token = $this->json();
        $this->assertArrayHasKey('id_token', $token, (string) json_encode($token));
        $this->assertSame('openid profile email', $token['scope']);

        $this->client->request('GET', '/jwks');
        $jwks = $this->json();
        $decoded = Jwt::decodeVerified($token['id_token'], $jwks);
        $this->assertNotNull($decoded);
        $claims = $decoded['claims'];
        $this->assertSame('https://example.com', $claims['iss']);
        $this->assertSame(self::CLIENT, $claims['aud']);
        $this->assertSame('n-0S6_WzA2Mj', $claims['nonce']);
        $this->assertSame(OpenIdConnect::accessTokenHash($token['access_token']), $claims['at_hash']);
        $this->assertSame(64, \strlen($claims['sub']));
        $this->assertSame(FixtureFactory::FIXTURE_USER, $claims['preferred_username']);

        $this->client->request('GET', '/userinfo', [], [], ['HTTP_AUTHORIZATION' => 'Bearer ' . $token['access_token']]);
        $info = $this->json();
        $this->assertSame($claims['sub'], $info['sub']);
        $this->assertStringContainsString('no-store', (string) $this->client->getResponse()->headers->get('Cache-Control'));

        $this->client->request('GET', '/userinfo', [], [], ['HTTP_AUTHORIZATION' => 'Bearer nope']);
        $this->assertSame(401, $this->client->getResponse()->getStatusCode());
        $this->assertStringContainsString('invalid_token', (string) $this->client->getResponse()->headers->get('WWW-Authenticate'));

        $this->client->request('POST', '/token', [
            'client_id' => self::CLIENT,
            'client_secret' => 'secret',
            'grant_type' => 'refresh_token',
            'refresh_token' => $token['refresh_token'],
        ]);
        $refreshed = $this->json();
        $refreshedClaims = Jwt::decodeVerified($refreshed['id_token'], $jwks)['claims'];
        $this->assertSame($claims['sub'], $refreshedClaims['sub']);
        $this->assertArrayNotHasKey('nonce', $refreshedClaims);

        $this->client->request('POST', '/revoke', ['token' => $refreshed['refresh_token'], 'client_id' => self::CLIENT, 'client_secret' => 'secret']);
        $this->assertSame(200, $this->client->getResponse()->getStatusCode());
        $this->client->request('POST', '/token', [
            'client_id' => self::CLIENT,
            'client_secret' => 'secret',
            'grant_type' => 'refresh_token',
            'refresh_token' => $refreshed['refresh_token'],
        ]);
        $this->assertSame(400, $this->client->getResponse()->getStatusCode());
        $this->assertSame('invalid_grant', $this->json()['error']);
        $this->assertStringContainsString('no-store', (string) $this->client->getResponse()->headers->get('Cache-Control'));

        $this->client->request('POST', '/revoke', ['token' => 'x', 'client_id' => self::CLIENT, 'client_secret' => 'wrong']);
        $this->assertSame(401, $this->client->getResponse()->getStatusCode());
        $this->assertSame('invalid_client', $this->json()['error']);

        $this->client->request('GET', '/logout', ['id_token_hint' => $token['id_token'], 'post_logout_redirect_uri' => self::REDIRECT_URI, 'state' => 'bye']);
        $this->assertSame(302, $this->client->getResponse()->getStatusCode());
        $this->assertSame(self::REDIRECT_URI . '?state=bye', $this->client->getResponse()->headers->get('Location'));

        $this->client->request('GET', '/logout', ['client_id' => self::CLIENT, 'post_logout_redirect_uri' => 'https://evil.example/']);
        $this->assertSame(400, $this->client->getResponse()->getStatusCode());
        $this->assertNull($this->client->getResponse()->headers->get('Location'));
    }

    public function testPromptNoneWithoutAUserIsLoginRequired(): void
    {
        $this->client->request('GET', '/authorize', [
            'client_id' => self::CLIENT,
            'response_type' => 'code',
            'scope' => 'openid',
            'state' => 's2',
            'prompt' => 'none',
            'redirect_uri' => self::REDIRECT_URI,
        ]);
        $this->assertSame(['error' => 'login_required', 'state' => 's2'], $this->redirectQuery());
    }

    public function testBadPromptIsInvalidRequest(): void
    {
        $this->client->request('GET', '/authorize', [
            'client_id' => self::CLIENT,
            'response_type' => 'code',
            'scope' => 'openid',
            'prompt' => 'none login',
            'redirect_uri' => self::REDIRECT_URI,
        ]);
        $this->assertSame('invalid_request', $this->redirectQuery()['error']);
    }

    public function testPromptNoneWithoutApprovalIsConsentRequired(): void
    {
        $this->loginUser();
        $this->client->request('GET', '/authorize', [
            'client_id' => self::CLIENT,
            'response_type' => 'code',
            'scope' => 'openid',
            'state' => 's3',
            'prompt' => 'none',
            'redirect_uri' => self::REDIRECT_URI,
        ]);
        $this->assertSame(['error' => 'consent_required', 'state' => 's3'], $this->redirectQuery());
    }
}
