<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\OpenIdConnect\EventListener;

use League\Bundle\OAuth2ServerBundle\OpenIdConnect\OpenIdConnect;
use Symfony\Component\Security\Http\Event\InteractiveLoginEvent;

/**
 * Remembers in the session when the user signed in (auth_time; prompt=login and max_age at oauth2_authorize).
 *
 * @author 7x <partners@se7enx.com>
 */
final class AuthTimeListener
{
    public function __invoke(InteractiveLoginEvent $event): void
    {
        $request = $event->getRequest();
        if ($request->hasSession()) {
            $request->getSession()->set(OpenIdConnect::AUTH_TIME_SESSION_KEY, time());
        }
    }
}
