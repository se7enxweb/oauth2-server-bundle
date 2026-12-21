<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\OpenIdConnect\Repository;

use League\Bundle\OAuth2ServerBundle\OpenIdConnect\ClaimsProviderInterface;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\GrantContext;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\GrantStore;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\OpenIdConnect;
use League\OAuth2\Server\Entities\AuthCodeEntityInterface;
use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Core\User\UserInterface;

/**
 * Keeps the OpenID Connect data of an authorization code with the scope openid (the nonce of the request, the time
 * the user signed in, the user's claims) and loads it when the token end point checks the code.
 *
 * @author 7x <partners@se7enx.com>
 */
final class AuthCodeRepository implements AuthCodeRepositoryInterface
{
    /** @var AuthCodeRepositoryInterface */
    private $inner;

    /** @var GrantStore */
    private $store;

    /** @var GrantContext */
    private $context;

    /** @var RequestStack */
    private $requestStack;

    /** @var TokenStorageInterface */
    private $tokenStorage;

    /** @var ClaimsProviderInterface */
    private $claimsProvider;

    public function __construct(AuthCodeRepositoryInterface $inner, GrantStore $store, GrantContext $context, RequestStack $requestStack, TokenStorageInterface $tokenStorage, ClaimsProviderInterface $claimsProvider)
    {
        $this->inner = $inner;
        $this->store = $store;
        $this->context = $context;
        $this->requestStack = $requestStack;
        $this->tokenStorage = $tokenStorage;
        $this->claimsProvider = $claimsProvider;
    }

    public function getNewAuthCode(): AuthCodeEntityInterface
    {
        return $this->inner->getNewAuthCode();
    }

    public function persistNewAuthCode(AuthCodeEntityInterface $authCodeEntity): void
    {
        $this->inner->persistNewAuthCode($authCodeEntity);
        $scopes = [];
        foreach ($authCodeEntity->getScopes() as $scope) {
            $scopes[] = $scope->getIdentifier();
        }
        $token = $this->tokenStorage->getToken();
        $user = null !== $token ? $token->getUser() : null;
        if (!OpenIdConnect::hasScope($scopes, OpenIdConnect::SCOPE_OPENID) || !$user instanceof UserInterface) {
            return;
        }
        $request = $this->requestStack->getCurrentRequest();
        $nonce = null;
        $authTime = null;
        if (null !== $request) {
            $value = $request->query->get('nonce') ?? $request->request->get('nonce');
            $nonce = \is_string($value) && '' !== $value && \strlen($value) <= OpenIdConnect::NONCE_MAX_LENGTH ? $value : null;
            if ($request->hasSession()) {
                $time = (int) $request->getSession()->get(OpenIdConnect::AUTH_TIME_SESSION_KEY, 0);
                $authTime = $time > 0 ? $time : null;
            }
        }
        $this->store->save(GrantStore::CODE, $authCodeEntity->getIdentifier(), [
            'nonce' => $nonce,
            'auth_time' => $authTime,
            'claims' => $this->claimsProvider->getClaims($user),
        ], $authCodeEntity->getExpiryDateTime());
    }

    public function revokeAuthCode(string $codeId): void
    {
        $this->inner->revokeAuthCode($codeId);
    }

    public function isAuthCodeRevoked(string $codeId): bool
    {
        $revoked = $this->inner->isAuthCodeRevoked($codeId);
        if (!$revoked) {
            $data = $this->store->get(GrantStore::CODE, $codeId);
            $this->context->set(null === $data ? null : ['grant' => 'authorization_code'] + $data);
        }

        return $revoked;
    }
}
