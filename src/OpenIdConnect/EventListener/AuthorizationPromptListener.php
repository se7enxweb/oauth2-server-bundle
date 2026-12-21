<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\OpenIdConnect\EventListener;

use League\Bundle\OAuth2ServerBundle\Manager\ClientManagerInterface;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\OpenIdConnect;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;

/**
 * OpenID Connect parameters of oauth2_authorize, before the firewall decides on the user (kernel.request, priority 9):
 *
 * - an invalid nonce, prompt or max_age is error=invalid_request; the scope openid needs response_type=code;
 * - prompt=none without a signed in user is error=login_required, never the sign-in page;
 * - prompt=login or select_account, and max_age: when the sign-in is older than the request (or than max_age), the
 *   user is signed out of the session, so the firewall shows the sign-in form; the time of the request is kept in the
 *   session, so the sign-in that follows satisfies it.
 *
 * Errors go to the redirect_uri only when it is one of the client's; otherwise the request goes on to the controller,
 * which refuses it without redirecting. The prompt values are left in the request attribute "_oauth2_prompt" for the
 * application's AuthorizationRequestResolveEvent listener (prompt=consent).
 *
 * @author 7x <partners@se7enx.com>
 */
final class AuthorizationPromptListener
{
    /** @var ClientManagerInterface */
    private $clientManager;

    /** @var TokenStorageInterface|null */
    private $tokenStorage;

    /** @var string */
    private $route;

    public function __construct(ClientManagerInterface $clientManager, ?TokenStorageInterface $tokenStorage = null, string $route = 'oauth2_authorize')
    {
        $this->clientManager = $clientManager;
        $this->tokenStorage = $tokenStorage;
        $this->route = $route;
    }

    public function __invoke(RequestEvent $event): void
    {
        $request = $event->getRequest();
        if (!$event->isMainRequest() || $request->attributes->get('_route') !== $this->route || !$request->isMethod('GET')) {
            return;
        }
        $scope = OpenIdConnect::string($request->query->get('scope'));
        $scopes = null !== $scope ? preg_split('/[ ]+/', $scope, -1, \PREG_SPLIT_NO_EMPTY) : false;
        $scopes = false === $scopes ? [] : $scopes;
        if (!OpenIdConnect::hasScope($scopes, OpenIdConnect::SCOPE_OPENID)) {
            return;
        }
        $redirectUri = $this->validRedirectUri($request);
        if (null === $redirectUri) {
            return;
        }
        try {
            OpenIdConnect::nonce($request->query->get('nonce'));
            $prompt = OpenIdConnect::prompt($request->query->get('prompt'));
            $maxAge = OpenIdConnect::maxAge($request->query->get('max_age'));
        } catch (\InvalidArgumentException $e) {
            $event->setResponse($this->error($request, $redirectUri, 'invalid_request', $e->getMessage()));

            return;
        }
        if ('code' !== $request->query->get('response_type')) {
            $event->setResponse($this->error($request, $redirectUri, 'unsupported_response_type', 'OpenID Connect uses response_type=code'));

            return;
        }
        $request->attributes->set('_oauth2_prompt', $prompt);
        $session = $request->hasSession() ? $request->getSession() : null;
        // signed in: a firewall's token in the session, or one set already (a stateless firewall, the test browser)
        $signedIn = (null !== $session && [] !== self::securityKeys($session->all()))
            || (null !== $this->tokenStorage && null !== $this->tokenStorage->getToken());
        if (\in_array('none', $prompt, true) && !$signedIn) {
            $event->setResponse($this->error($request, $redirectUri, 'login_required'));

            return;
        }
        $fresh = \in_array('login', $prompt, true) || \in_array('select_account', $prompt, true);
        if (null === $session || !$signedIn || (!$fresh && null === $maxAge)) {
            return;
        }
        $key = hash('sha256', (string) $request->getQueryString());
        $now = time();
        $requests = (array) $session->get(OpenIdConnect::LOGIN_REQUESTS_SESSION_KEY, []);
        if ($fresh && !isset($requests[$key])) {
            $requests[$key] = $now;
            $session->set(OpenIdConnect::LOGIN_REQUESTS_SESSION_KEY, \array_slice($requests, -10, null, true));
        }
        $authTime = (int) $session->get(OpenIdConnect::AUTH_TIME_SESSION_KEY, 0);
        if (OpenIdConnect::freshLoginNeeded($prompt, $maxAge, $authTime > 0 ? $authTime : null, $now, $fresh ? (int) $requests[$key] : null)) {
            if (\in_array('none', $prompt, true)) {
                $event->setResponse($this->error($request, $redirectUri, 'login_required'));

                return;
            }
            // signed out of the session: the firewall shows the sign-in form and comes back to this request
            foreach (self::securityKeys($session->all()) as $name) {
                $session->remove($name);
            }
            $session->remove(OpenIdConnect::AUTH_TIME_SESSION_KEY);
            $session->migrate(true);

            return;
        }
        unset($requests[$key]);
        $session->set(OpenIdConnect::LOGIN_REQUESTS_SESSION_KEY, $requests);
    }

    /**
     * The session attributes of the security firewalls (_security_<context>).
     *
     * @param array<array-key, mixed> $attributes
     *
     * @return list<string>
     */
    private static function securityKeys(array $attributes): array
    {
        $keys = [];
        foreach (array_keys($attributes) as $name) {
            $name = (string) $name;
            if (str_starts_with($name, '_security_') && '_security_' !== $name) {
                $keys[] = $name;
            }
        }

        return $keys;
    }

    private function validRedirectUri(Request $request): ?string
    {
        $clientId = $request->query->get('client_id');
        $redirectUri = $request->query->get('redirect_uri');
        if (!\is_string($clientId) || !\is_string($redirectUri) || '' === $redirectUri) {
            return null;
        }
        $client = $this->clientManager->find($clientId);
        if (null === $client || !$client->isActive()) {
            return null;
        }
        foreach ($client->getRedirectUris() as $uri) {
            if ((string) $uri === $redirectUri) {
                return $redirectUri;
            }
        }

        return null;
    }

    private function error(Request $request, string $redirectUri, string $error, ?string $description = null): RedirectResponse
    {
        $parameters = ['error' => $error];
        if (null !== $description) {
            $parameters['error_description'] = $description;
        }
        $state = $request->query->get('state');
        if (\is_string($state)) {
            $parameters['state'] = $state;
        }

        return new RedirectResponse($redirectUri . (!str_contains($redirectUri, '?') ? '?' : '&') . http_build_query($parameters, '', '&', \PHP_QUERY_RFC3986));
    }
}
