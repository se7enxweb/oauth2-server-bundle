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
 * The access and refresh tokens and the keys are set by the authorization server for each response, as for its parent.
 *
 * @psalm-suppress PropertyNotSetInConstructor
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
        $claims = null !== $data ? OpenIdConnect::grantClaims($data) : null;
        if (null === $data || null === $claims) {
            return $response;
        }
        $body = Jwt::object(json_decode((string) $response->getBody(), true));
        $accessToken = $body['access_token'] ?? null;
        if (null === $body || !\is_string($accessToken)) {
            return $response;
        }
        $authTime = $data['auth_time'] ?? null;
        $nonce = $data['nonce'] ?? null;
        $body['id_token'] = $this->issuer->issue(
            $this->accessToken->getClient()->getIdentifier(),
            $claims,
            $scopes,
            \is_int($authTime) ? $authTime : null,
            'authorization_code' === ($data['grant'] ?? null) && \is_string($nonce) ? $nonce : null,
            $accessToken
        );
        $body['scope'] = implode(' ', $scopes);

        return $response->withBody(Stream::create((string) json_encode($body)));
    }
}
