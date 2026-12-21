<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\OpenIdConnect\Controller;

use League\Bundle\OAuth2ServerBundle\Manager\AccessTokenManagerInterface;
use League\Bundle\OAuth2ServerBundle\Manager\ClientManagerInterface;
use League\Bundle\OAuth2ServerBundle\Manager\RefreshTokenManagerInterface;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\RefreshTokenDecrypter;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\ResourceServer;
use Symfony\Bridge\PsrHttpMessage\HttpMessageFactoryInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Token revocation (RFC 7009), POST token (token_type_hint is read but not needed): an access token or a refresh token
 * of the authenticated client is revoked, a refresh token together with its access token; any other token is left
 * alone. The answer is 200 either way. The client authenticates as at the token end point (client_secret_basic,
 * client_secret_post, or its client_id alone for a public client); errors are the JSON of RFC 6749, section 5.2.
 *
 * @author 7x <partners@se7enx.com>
 */
final class RevocationController
{
    /** @var ClientManagerInterface */
    private $clientManager;

    /** @var AccessTokenManagerInterface */
    private $accessTokenManager;

    /** @var RefreshTokenManagerInterface */
    private $refreshTokenManager;

    /** @var ResourceServer */
    private $resourceServer;

    /** @var HttpMessageFactoryInterface */
    private $httpMessageFactory;

    /** @var RefreshTokenDecrypter */
    private $decrypter;

    /** @var ClientRepositoryInterface */
    private $clientRepository;

    public function __construct(ClientManagerInterface $clientManager, AccessTokenManagerInterface $accessTokenManager, RefreshTokenManagerInterface $refreshTokenManager, ResourceServer $resourceServer, HttpMessageFactoryInterface $httpMessageFactory, RefreshTokenDecrypter $decrypter, ClientRepositoryInterface $clientRepository)
    {
        $this->clientRepository = $clientRepository;
        $this->clientManager = $clientManager;
        $this->accessTokenManager = $accessTokenManager;
        $this->refreshTokenManager = $refreshTokenManager;
        $this->resourceServer = $resourceServer;
        $this->httpMessageFactory = $httpMessageFactory;
        $this->decrypter = $decrypter;
    }

    public function indexAction(Request $request): Response
    {
        $token = $request->request->get('token');
        if (!\is_string($token) || '' === $token) {
            return self::error('invalid_request', 'Missing token parameter.');
        }
        $clientId = $request->request->get('client_id');
        $secret = $request->request->get('client_secret');
        $basicUser = $request->getUser();
        if (null !== $basicUser && '' !== $basicUser) {
            $clientId = urldecode($basicUser);
            $secret = urldecode((string) $request->getPassword());
        }
        $client = \is_string($clientId) ? $this->clientManager->find($clientId) : null;
        if (null === $client || !$client->isActive()) {
            return self::error('invalid_client');
        }
        // the client authenticates as at the token end point (the bundle's client repository: a public client without a
        // secret, a confidential one with its secret, however the secret is stored)
        if (!$client->isConfidential() && null !== $secret && '' !== $secret) {
            return self::error('invalid_client');
        }
        if (!$this->clientRepository->validateClient($client->getIdentifier(), \is_string($secret) ? $secret : null, null)) {
            return self::error('invalid_client');
        }

        $payload = $this->decrypter->payload($token);
        if (null !== $payload) {
            if (hash_equals((string) $payload['client_id'], $client->getIdentifier())) {
                $refresh = $this->refreshTokenManager->find((string) $payload['refresh_token_id']);
                if (null !== $refresh) {
                    $refresh->revoke();
                    $this->refreshTokenManager->save($refresh);
                }
                $this->revokeAccessToken(isset($payload['access_token_id']) ? (string) $payload['access_token_id'] : null);
            }
        } else {
            $check = $request->duplicate([], []);
            $check->headers->set('Authorization', 'Bearer ' . $token);
            try {
                $validated = $this->resourceServer->validateAuthenticatedRequest($this->httpMessageFactory->createRequest($check));
                if (hash_equals((string) $validated->getAttribute('oauth_client_id'), $client->getIdentifier())) {
                    $this->revokeAccessToken((string) $validated->getAttribute('oauth_access_token_id'));
                }
            } catch (OAuthServerException $e) {
                // unknown, expired or already revoked: nothing to do (RFC 7009, section 2.2)
            }
        }

        return new Response('', 200, ['Cache-Control' => 'no-store', 'Pragma' => 'no-cache']);
    }

    private function revokeAccessToken(?string $identifier): void
    {
        $accessToken = null !== $identifier ? $this->accessTokenManager->find($identifier) : null;
        if (null !== $accessToken) {
            $accessToken->revoke();
            $this->accessTokenManager->save($accessToken);
        }
    }

    private static function error(string $error, ?string $description = null): JsonResponse
    {
        $data = ['error' => $error];
        if (null !== $description) {
            $data['error_description'] = $description;
        }
        $headers = ['Cache-Control' => 'no-store', 'Pragma' => 'no-cache'];
        if ('invalid_client' === $error) {
            $headers['WWW-Authenticate'] = 'Basic realm="OAuth"';
        }

        return new JsonResponse($data, 'invalid_client' === $error ? 401 : 400, $headers);
    }
}
