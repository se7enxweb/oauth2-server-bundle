<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\OpenIdConnect\Controller;

use League\Bundle\OAuth2ServerBundle\Manager\ClientManagerInterface;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\ClaimsProviderInterface;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\IdTokenIssuer;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\Jwt;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\OpenIdConnect;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Core\User\UserInterface;

/**
 * RP-initiated logout (OpenID Connect RP-Initiated Logout 1.0), GET or the POST of its confirmation form:
 * id_token_hint, client_id, post_logout_redirect_uri, state.
 *
 * - The hint must be an ID token this server signed for this issuer (expired is fine). Its sub decides: the signed in
 *   user of the hint is signed out at once; otherwise the user confirms on a page bound to the session by a one-time
 *   value, so another site cannot sign users out with a link.
 * - post_logout_redirect_uri must be one of the redirect URIs of the client (named by the hint or client_id); any
 *   other address gets a 400 page and no redirect. state comes back with it.
 *
 * @author 7x <partners@se7enx.com>
 */
final class EndSessionController
{
    private const NONCE_SESSION_KEY = '_league_oauth2_server.oidc_logout_nonce';

    /** @var IdTokenIssuer */
    private $issuer;

    /** @var ClientManagerInterface */
    private $clientManager;

    /** @var TokenStorageInterface */
    private $tokenStorage;

    /** @var ClaimsProviderInterface */
    private $claimsProvider;

    public function __construct(IdTokenIssuer $issuer, ClientManagerInterface $clientManager, TokenStorageInterface $tokenStorage, ClaimsProviderInterface $claimsProvider)
    {
        $this->issuer = $issuer;
        $this->clientManager = $clientManager;
        $this->tokenStorage = $tokenStorage;
        $this->claimsProvider = $claimsProvider;
    }

    public function indexAction(Request $request): Response
    {
        $posted = $request->isMethod('POST');
        $bag = $posted ? $request->request : $request->query;
        $parameter = static function (string $name) use ($bag): ?string {
            $value = $bag->get($name);

            return \is_string($value) && '' !== $value ? $value : null;
        };
        $hint = $parameter('id_token_hint');
        $clientId = $parameter('client_id');
        $redirectUri = $parameter('post_logout_redirect_uri');
        $state = $parameter('state');

        $hintClaims = null;
        if (null !== $hint) {
            $decoded = Jwt::decodeVerified($hint, $this->issuer->getKeys()->jwks());
            $hintClaims = null !== $decoded && ($decoded['claims']['iss'] ?? null) === $this->issuer->getIssuer() && \is_string($decoded['claims']['sub'] ?? null)
                ? $decoded['claims'] : null;
            if (null === $hintClaims) {
                return self::page('The sign-out request names an ID token that this site did not issue.', 400);
            }
            $audience = OpenIdConnect::audience($hintClaims);
            if (null !== $clientId && $clientId !== $audience) {
                return self::page('The sign-out request names two different applications.', 400);
            }
            $clientId = $audience;
        }
        $client = null !== $clientId ? $this->clientManager->find($clientId) : null;
        if (null !== $clientId && null === $client) {
            return self::page('The application of the sign-out request is not known.', 400);
        }
        if (null !== $redirectUri) {
            $registered = false;
            foreach (null !== $client ? $client->getRedirectUris() : [] as $uri) {
                $registered = $registered || (string) $uri === $redirectUri;
            }
            if (!$registered) {
                return self::page('The address to return to is not one of the application\'s registered addresses.', 400);
            }
        }

        $token = $this->tokenStorage->getToken();
        $user = null !== $token ? $token->getUser() : null;
        if ($user instanceof UserInterface) {
            $session = $request->hasSession() ? $request->getSession() : null;
            $sameUser = null !== $hintClaims && hash_equals((string) ($this->claimsProvider->getClaims($user)['sub'] ?? ''), (string) $hintClaims['sub']);
            $confirmed = false;
            if ($posted && null !== $request->request->get('logout') && null !== $session) {
                $expected = (string) $session->get(self::NONCE_SESSION_KEY, '');
                $session->remove(self::NONCE_SESSION_KEY);
                $confirmed = '' !== $expected && hash_equals($expected, (string) $request->request->get('_nonce'));
            }
            if ($sameUser || $confirmed) {
                $this->tokenStorage->setToken(null);
                if (null !== $session) {
                    $session->invalidate();
                }
            } elseif (!($posted && null !== $request->request->get('cancel'))) {
                $nonce = bin2hex(random_bytes(16));
                if (null !== $session) {
                    $session->set(self::NONCE_SESSION_KEY, $nonce);
                }

                return self::confirmation($request, array_filter([
                    'id_token_hint' => $hint, 'client_id' => null === $hint ? $clientId : null,
                    'post_logout_redirect_uri' => $redirectUri, 'state' => $state, '_nonce' => $nonce,
                ], static function ($value): bool { return null !== $value; }));
            }
        }

        if (null !== $redirectUri) {
            return new RedirectResponse($redirectUri . (null !== $state ? (!str_contains($redirectUri, '?') ? '?' : '&') . 'state=' . rawurlencode($state) : ''));
        }

        return self::page($user instanceof UserInterface && null !== $this->tokenStorage->getToken() ? 'You are still signed in.' : 'You are signed out.', 200);
    }

    private static function page(string $message, int $status): Response
    {
        $html = '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Sign out</title></head><body><main><h1>Sign out</h1><p>'
              . htmlspecialchars($message, \ENT_QUOTES, 'UTF-8') . '</p></main></body></html>';

        return new Response($html, $status, ['Content-Type' => 'text/html; charset=UTF-8', 'Cache-Control' => 'no-store']);
    }

    /**
     * @param array<string, string> $fields
     */
    private static function confirmation(Request $request, array $fields): Response
    {
        $hidden = '';
        foreach ($fields as $name => $value) {
            $hidden .= '<input type="hidden" name="' . htmlspecialchars($name, \ENT_QUOTES, 'UTF-8') . '" value="' . htmlspecialchars($value, \ENT_QUOTES, 'UTF-8') . '">';
        }
        $action = htmlspecialchars($request->getBaseUrl() . $request->getPathInfo(), \ENT_QUOTES, 'UTF-8');
        $html = '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Sign out</title></head><body><main><h1>Sign out</h1>'
              . '<p>An application asks to sign you out of this website.</p><form method="post" action="' . $action . '">' . $hidden
              . '<button type="submit" name="logout" value="1">Sign out</button> <button type="submit" name="cancel" value="1">Stay signed in</button>'
              . '</form></main></body></html>';

        return new Response($html, 200, ['Content-Type' => 'text/html; charset=UTF-8', 'Cache-Control' => 'no-store']);
    }
}
