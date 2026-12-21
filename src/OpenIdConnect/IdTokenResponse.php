<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\OpenIdConnect;

use League\OAuth2\Server\ResponseTypes\BearerTokenResponse;
use Nyholm\Psr7\Stream;
use Psr\Http\Message\ResponseInterface;

/**
 * The token response with an ID token (OpenID Connect Core, section 3.1.3.3) when the access token has the scope
 * openid, with the nonce of the authorization request (not on a refresh), the time the user signed in and at_hash
 * of the access token in this response. Without the scope openid it is the plain bearer token response.
 *
 * @author 7x <partners@se7enx.com>
 */
class IdTokenResponse extends BearerTokenResponse
{
    /** @var IdTokenIssuer */
    private $issuer;

    /** @var GrantContext */
    private $context;

    /** @var GrantStore */
    private $store;

    public function __construct(IdTokenIssuer $issuer, GrantContext $context, GrantStore $store)
    {
        $this->issuer = $issuer;
        $this->context = $context;
        $this->store = $store;
    }

    public function generateHttpResponse(ResponseInterface $response): ResponseInterface
    {
        $response = parent::generateHttpResponse($response);
        $scopes = [];
        foreach ($this->accessToken->getScopes() as $scope) {
            $scopes[] = $scope->getIdentifier();
        }
        if (!OpenIdConnect::hasScope($scopes, OpenIdConnect::SCOPE_OPENID)) {
            return $response;
        }
        $data = $this->context->get() ?? $this->store->get(GrantStore::ACCESS_TOKEN, $this->accessToken->getIdentifier());
        if (null === $data || !isset($data['claims']['sub'])) {
            return $response;
        }
        $body = json_decode((string) $response->getBody(), true);
        if (!\is_array($body) || !isset($body['access_token'])) {
            return $response;
        }
        $body['id_token'] = $this->issuer->issue(
            $this->accessToken->getClient()->getIdentifier(),
            $data['claims'],
            $scopes,
            isset($data['auth_time']) ? (int) $data['auth_time'] : null,
            ($data['grant'] ?? null) === 'authorization_code' ? ($data['nonce'] ?? null) : null,
            (string) $body['access_token']
        );
        $body['scope'] = implode(' ', $scopes);

        return $response->withBody(Stream::create((string) json_encode($body)));
    }
}
