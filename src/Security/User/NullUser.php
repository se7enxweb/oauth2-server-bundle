<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\Security\User;

use Symfony\Component\Security\Core\User\UserInterface;

/**
 * @psalm-immutable
 *
 * @author Mathias Arlaud <mathias.arlaud@gmail.com>
 */
final class NullUser implements UserInterface
{
    /**
     * @psalm-mutation-free
     */
    public function getUsername(): string
    {
        return '';
    }

    /**
     * The user of a client credentials grant has no identifier (Symfony 7 declares it non-empty).
     *
     * @psalm-suppress InvalidReturnType
     * @psalm-suppress InvalidReturnStatement
     */
    public function getUserIdentifier(): string
    {
        return '';
    }

    /**
     * @psalm-mutation-free
     */
    public function getPassword(): ?string
    {
        return null;
    }

    /**
     * @psalm-mutation-free
     */
    public function getSalt(): ?string
    {
        return null;
    }

    /**
     * @psalm-mutation-free
     */
    public function getRoles(): array
    {
        return [];
    }

    /**
     * @psalm-mutation-free
     */
    public function eraseCredentials(): void
    {
        return;
    }
}
