<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\OpenIdConnect\Controller;

use League\Bundle\OAuth2ServerBundle\OpenIdConnect\GrantStore;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\OpenIdConnect;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\ResourceServer;
use Symfony\Bridge\PsrHttpMessage\HttpMessageFactoryInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * The userinfo end point (OpenID Connect Core, section 5.3), GET or POST: the claims of the user of a bearer access
 * token (the Authorization header, or access_token in a form body), as far as its scope releases them, as they were
 * when the user authorized the client. It checks the token itself (no firewall needed), with the errors of RFC 6750:
 * 401 invalid_token, 403 insufficient_scope, and WWW-Authenticate: Bearer.
 *
 * @author 7x <partners@se7enx.com>
 */
final class UserInfoController
{
    /** @var ResourceServer */
    private $resourceServer;

    /** @var HttpMessageFactoryInterface */
    private $httpMessageFactory;

    /** @var GrantStore */
    private $store;

    public function __construct(ResourceServer $resourceServer, HttpMessageFactoryInterface $httpMessageFactory, GrantStore $store)
    {
        $this->resourceServer = $resourceServer;
        $this->httpMessageFactory = $httpMessageFactory;
        $this->store = $store;
    }

    public function indexAction(Request $request): Response
    {
        $header = $request->headers->get('Authorization');
        $posted = $request->isMethod('POST') ? $request->request->get('access_token') : null;
        if ((null === $header || '' === $header) && \is_string($posted) && '' !== $posted) {
            $request = $request->duplicate();
            $request->headers->set('Authorization', 'Bearer ' . $posted);
            $header = $request->headers->get('Authorization');
        }
        if (null === $header || '' === $header) {
            return self::bearerError(null);
        }
        try {
            $validated = $this->resourceServer->validateAuthenticatedRequest($this->httpMessageFactory->createRequest($request));
        } catch (OAuthServerException $e) {
            return self::bearerError('invalid_token', 'The access token is unknown, revoked or expired.');
        }
        $scopes = OpenIdConnect::strings($validated->getAttribute('oauth_scopes', []));
        if (!OpenIdConnect::hasScope($scopes, OpenIdConnect::SCOPE_OPENID)) {
            return self::bearerError('insufficient_scope', 'The access token was not issued for the scope openid.');
        }
        $tokenId = OpenIdConnect::string($validated->getAttribute('oauth_access_token_id'));
        $data = null !== $tokenId ? $this->store->get(GrantStore::ACCESS_TOKEN, $tokenId) : null;
        $claims = null !== $data ? OpenIdConnect::grantClaims($data) : null;
        if (null === $claims) {
            return self::bearerError('invalid_token', 'The access token carries no OpenID Connect grant.');
        }
        $response = new JsonResponse(OpenIdConnect::userClaims($claims, $scopes));
        $response->setEncodingOptions(\JSON_UNESCAPED_SLASHES | \JSON_UNESCAPED_UNICODE);
        $response->headers->set('Cache-Control', 'no-store');
        $response->headers->set('Pragma', 'no-cache');

        return $response;
    }

    public static function bearerError(?string $error, ?string $description = null): Response
    {
        $codes = ['invalid_request' => 400, 'invalid_token' => 401, 'insufficient_scope' => 403];
        $challenge = 'Bearer realm="OAuth"';
        $data = null;
        if (null !== $error) {
            $challenge .= ', error="' . $error . '"';
            $data = ['error' => $error];
            if (null !== $description) {
                $challenge .= ', error_description="' . $description . '"';
                $data['error_description'] = $description;
            }
        }
        $headers = ['WWW-Authenticate' => $challenge, 'Cache-Control' => 'no-store'];

        return null === $data ? new Response('', 401, $headers) : new JsonResponse($data, $codes[$error] ?? 401, $headers);
    }
}
