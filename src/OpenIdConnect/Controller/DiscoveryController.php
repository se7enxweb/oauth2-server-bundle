<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\OpenIdConnect\Controller;

use League\Bundle\OAuth2ServerBundle\OpenIdConnect\IdTokenIssuer;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\OpenIdConnect;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;

/**
 * OpenID Connect Discovery 1.0 (/.well-known/openid-configuration below the bundle's routes) and the JWKS document.
 * The issuer is configured (league_oauth2_server.openid_connect.issuer), never taken from the request's Host header;
 * the end points are the bundle's routes on the issuer's scheme and host.
 *
 * @author 7x <partners@se7enx.com>
 */
final class DiscoveryController
{
    /** @var IdTokenIssuer */
    private $issuer;

    /** @var UrlGeneratorInterface */
    private $urlGenerator;

    /** @var string[] */
    private $scopes;

    /** @var string[] */
    private $grantTypes;

    /**
     * @param string[] $scopes the available scopes
     * @param string[] $grantTypes the enabled grant types
     */
    public function __construct(IdTokenIssuer $issuer, UrlGeneratorInterface $urlGenerator, array $scopes, array $grantTypes)
    {
        $this->issuer = $issuer;
        $this->urlGenerator = $urlGenerator;
        $this->scopes = array_values(array_unique(array_merge(OpenIdConnect::supportedScopes(), $scopes)));
        $this->grantTypes = $grantTypes;
    }

    public function configurationAction(): JsonResponse
    {
        $issuer = $this->issuer->getIssuer();
        $parts = parse_url($issuer);
        $origin = ($parts['scheme'] ?? 'https') . '://' . ($parts['host'] ?? '') . (isset($parts['port']) ? ':' . (string) $parts['port'] : '');
        $url = function (string $route) use ($origin): string {
            return $origin . $this->urlGenerator->generate($route, [], UrlGeneratorInterface::ABSOLUTE_PATH);
        };
        $response = new JsonResponse([
            'issuer' => $issuer,
            'authorization_endpoint' => $url('oauth2_authorize'),
            'token_endpoint' => $url('oauth2_token'),
            'userinfo_endpoint' => $url('oauth2_userinfo'),
            'jwks_uri' => $url('oauth2_jwks'),
            'end_session_endpoint' => $url('oauth2_end_session'),
            'revocation_endpoint' => $url('oauth2_revoke'),
            'revocation_endpoint_auth_methods_supported' => ['client_secret_basic', 'client_secret_post', 'none'],
            'scopes_supported' => $this->scopes,
            'response_types_supported' => ['code'],
            'response_modes_supported' => ['query'],
            'grant_types_supported' => $this->grantTypes,
            'subject_types_supported' => ['public'],
            'id_token_signing_alg_values_supported' => [$this->issuer->getAlgorithm()],
            'token_endpoint_auth_methods_supported' => ['client_secret_basic', 'client_secret_post', 'none'],
            'code_challenge_methods_supported' => ['S256'],
            'claims_supported' => ['iss', 'sub', 'aud', 'exp', 'iat', 'auth_time', 'nonce', 'at_hash', 'name', 'given_name',
                'family_name', 'preferred_username', 'updated_at', 'email', 'email_verified'],
            'claims_parameter_supported' => false,
            'request_parameter_supported' => false,
            'request_uri_parameter_supported' => false,
            'prompt_values_supported' => ['none', 'login', 'consent', 'select_account'],
        ]);
        $response->setEncodingOptions(\JSON_UNESCAPED_SLASHES);
        $response->headers->set('Cache-Control', 'public, max-age=3600');

        return $response;
    }

    public function jwksAction(): JsonResponse
    {
        $keys = $this->issuer->getKeys();
        try {
            $keys->signingKey($this->issuer->getAlgorithm());
        } catch (\RuntimeException $e) {
            return new JsonResponse(['error' => 'server_error'], 500, ['Cache-Control' => 'no-store']);
        }
        $response = new JsonResponse($keys->jwks());
        $response->setEncodingOptions(\JSON_UNESCAPED_SLASHES);
        $response->headers->set('Cache-Control', 'public, max-age=3600');

        return $response;
    }
}
