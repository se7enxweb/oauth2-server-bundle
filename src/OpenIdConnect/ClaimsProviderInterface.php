<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\OpenIdConnect;

use Symfony\Component\Security\Core\User\UserInterface;

/**
 * The claims of a signed in user, taken when the user authorizes a client (oauth2_authorize) and kept with the grant:
 * the ID token and userinfo release them by scope.
 *
 * @author 7x <partners@se7enx.com>
 */
interface ClaimsProviderInterface
{
    /**
     * @return array<string, mixed> at least sub (stable and opaque: never the login or the e-mail address); also name,
     *                              given_name, family_name, preferred_username, updated_at, email, email_verified
     */
    public function getClaims(UserInterface $user): array;
}
