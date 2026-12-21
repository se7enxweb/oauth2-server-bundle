<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\OpenIdConnect;

use Symfony\Component\Security\Core\User\UserInterface;

/**
 * The claims of a user without knowing the application: a user that wraps an API user (getAPIUser(), as Exponential
 * Platform and Ibexa DXP users do) gives its login, e-mail address, content name, the fields first_name and last_name
 * and its content remote ID, from which sub is made; any other user gives its identifier and, when it has them,
 * getEmail(), getName(), getFirstName() and getLastName(). sub is a SHA-256: of the remote ID, else an HMAC of the
 * user identifier under the installation's secret. Replace it with a service of your own for other claims.
 *
 * @author 7x <partners@se7enx.com>
 */
final class DefaultClaimsProvider implements ClaimsProviderInterface
{
    /** @var string */
    private $secret;

    /** @var bool */
    private $emailVerified;

    public function __construct(string $secret, bool $emailVerified = false)
    {
        $this->secret = $secret;
        $this->emailVerified = $emailVerified;
    }

    /**
     * The user object is duck-typed (an API user of the application, whatever its class), so its properties are mixed.
     *
     * @psalm-suppress MixedAssignment
     * @psalm-suppress MixedPropertyFetch
     * @psalm-suppress MixedOperand
     * @psalm-suppress MixedMethodCall
     * @psalm-suppress DeprecatedMethod getUsername() of a Symfony 5.4 user without getUserIdentifier()
     * @psalm-suppress UndefinedInterfaceMethod getUsername() exists on UserInterface up to Symfony 5.4 only
     * @psalm-suppress RedundantCondition getUserIdentifier() is part of UserInterface only from Symfony 6 on
     */
    public function getClaims(UserInterface $user): array
    {
        // Symfony 5.4 (Exponential Platform 4.6): the security user of the platform has getUsername() only
        $identifier = method_exists($user, 'getUserIdentifier') ? $user->getUserIdentifier() : $user->getUsername();
        $claims = [
            'sub' => hash_hmac('sha256', 'oidc-sub:' . $identifier, $this->secret),
            'preferred_username' => $identifier,
            'email_verified' => $this->emailVerified,
        ];
        if (method_exists($user, 'getAPIUser')) {
            try {
                $apiUser = $user->getAPIUser();
                if (!\is_object($apiUser)) {
                    return $claims;
                }
                $info = $apiUser->contentInfo ?? null;
                if (null !== $info && !empty($info->remoteId)) {
                    $claims['sub'] = hash('sha256', 'oidc-sub:' . $info->remoteId);
                }
                $claims['preferred_username'] = (string) ($apiUser->login ?? $identifier);
                $claims['email'] = (string) ($apiUser->email ?? '');
                if (null !== $info) {
                    $claims['name'] = (string) ($info->name ?? '');
                    if (isset($info->modificationDate) && $info->modificationDate instanceof \DateTimeInterface) {
                        $claims['updated_at'] = $info->modificationDate->getTimestamp();
                    }
                }
                foreach (['given_name' => 'first_name', 'family_name' => 'last_name'] as $claim => $field) {
                    $value = method_exists($apiUser, 'getFieldValue') ? $apiUser->getFieldValue($field) : null;
                    if (null !== $value && isset($value->text)) {
                        $claims[$claim] = trim((string) $value->text);
                    }
                }
            } catch (\Throwable $e) {
                // a user whose content cannot be read keeps the claims above
            }

            return $claims;
        }
        foreach (['email' => 'getEmail', 'name' => 'getName', 'given_name' => 'getFirstName', 'family_name' => 'getLastName'] as $claim => $method) {
            if (method_exists($user, $method)) {
                $value = $user->{$method}();
                if (\is_string($value) && '' !== $value) {
                    $claims[$claim] = $value;
                }
            }
        }

        return $claims;
    }
}
