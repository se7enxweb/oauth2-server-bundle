<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\DependencyInjection;

use Doctrine\Bundle\DoctrineBundle\DoctrineBundle;
use League\Bundle\OAuth2ServerBundle\AuthorizationServer\GrantTypeInterface;
use League\Bundle\OAuth2ServerBundle\Command\CreateClientCommand;
use League\Bundle\OAuth2ServerBundle\Command\GenerateKeyPairCommand;
use League\Bundle\OAuth2ServerBundle\DBAL\Type\Grant as GrantType;
use League\Bundle\OAuth2ServerBundle\DBAL\Type\RedirectUri as RedirectUriType;
use League\Bundle\OAuth2ServerBundle\DBAL\Type\Scope as ScopeType;
use League\Bundle\OAuth2ServerBundle\Manager\AccessTokenManagerInterface;
use League\Bundle\OAuth2ServerBundle\Manager\AuthorizationCodeManagerInterface;
use League\Bundle\OAuth2ServerBundle\Manager\ClientManagerInterface;
use League\Bundle\OAuth2ServerBundle\Manager\Doctrine\AccessTokenManager;
use League\Bundle\OAuth2ServerBundle\Manager\Doctrine\AuthorizationCodeManager;
use League\Bundle\OAuth2ServerBundle\Manager\Doctrine\ClientManager;
use League\Bundle\OAuth2ServerBundle\Manager\Doctrine\RefreshTokenManager;
use League\Bundle\OAuth2ServerBundle\Manager\InMemory\AccessTokenManager as InMemoryAccessTokenManager;
use League\Bundle\OAuth2ServerBundle\Manager\RefreshTokenManagerInterface;
use League\Bundle\OAuth2ServerBundle\Manager\ScopeManagerInterface;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\ClaimsProviderInterface;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\Controller\DiscoveryController;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\GrantStore;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\IdTokenResponse;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\KeyStoreInterface;
use League\Bundle\OAuth2ServerBundle\Persistence\Mapping\Driver;
use League\Bundle\OAuth2ServerBundle\Security\Authenticator\OAuth2Authenticator;
use League\Bundle\OAuth2ServerBundle\Service\CredentialsRevoker\DoctrineCredentialsRevoker;
use League\Bundle\OAuth2ServerBundle\Service\CredentialsRevokerInterface;
use League\Bundle\OAuth2ServerBundle\ValueObject\Scope as ScopeModel;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\Grant\AuthCodeGrant;
use League\OAuth2\Server\Grant\ClientCredentialsGrant;
use League\OAuth2\Server\Grant\ImplicitGrant;
use League\OAuth2\Server\Grant\PasswordGrant;
use League\OAuth2\Server\Grant\RefreshTokenGrant;
use League\OAuth2\Server\ResourceServer;
use Symfony\Bundle\SecurityBundle\SecurityBundle;
use Symfony\Component\Config\FileLocator;
use Symfony\Component\Config\Loader\LoaderInterface;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\DependencyInjection\Extension\Extension;
use Symfony\Component\DependencyInjection\Extension\PrependExtensionInterface;
use Symfony\Component\DependencyInjection\Loader\PhpFileLoader;
use Symfony\Component\DependencyInjection\Reference;

final class LeagueOAuth2ServerExtension extends Extension implements PrependExtensionInterface, CompilerPassInterface
{
    /**
     * @return void
     *
     * @throws \Exception
     */
    public function load(array $configs, ContainerBuilder $container)
    {
        $loader = new PhpFileLoader($container, new FileLocator(__DIR__ . '/../Resources/config'));
        $loader->load('services.php');

        $config = $this->processConfiguration(new Configuration(), $configs);

        $this->configureAccessTokenSaving($loader, $container, $config['authorization_server']);
        $this->configurePersistence($loader, $container, $config);
        $this->configureAuthorizationServer($container, $config['authorization_server']);
        $this->configureResourceServer($container, $config['resource_server']);
        if ($config['openid_connect']['enabled']) {
            // the scopes of OpenID Connect are always available
            $config['scopes']['available'] = array_values(array_unique(array_merge($config['scopes']['available'], ['openid', 'profile', 'email'])));
        }
        $this->configureScopes($container, $config['scopes']);
        $this->configureOpenIdConnect($loader, $container, $config);

        $container->findDefinition(OAuth2Authenticator::class)
            ->setArgument(3, $config['role_prefix']);

        $container->registerForAutoconfiguration(GrantTypeInterface::class)
            ->addTag('league.oauth2_server.authorization_server.grant');

        $container
            ->findDefinition(CreateClientCommand::class)
            ->replaceArgument(1, $config['client']['classname'])
        ;

        $container
            ->findDefinition(GenerateKeyPairCommand::class)
            ->replaceArgument(1, $config['authorization_server']['private_key'])
            ->replaceArgument(2, $config['resource_server']['public_key'])
            ->replaceArgument(3, $config['authorization_server']['private_key_passphrase'])
        ;
    }

    public function getAlias(): string
    {
        return 'league_oauth2_server';
    }

    /**
     * @return void
     */
    public function prepend(ContainerBuilder $container)
    {
        $container->prependExtensionConfig('doctrine', [
            'dbal' => [
                'connections' => null,
                'types' => [
                    'oauth2_grant' => GrantType::class,
                    'oauth2_redirect_uri' => RedirectUriType::class,
                    'oauth2_scope' => ScopeType::class,
                ],
            ],
        ]);
    }

    /**
     * @return void
     */
    public function process(ContainerBuilder $container)
    {
        $this->assertRequiredBundlesAreEnabled($container);
    }

    private function assertRequiredBundlesAreEnabled(ContainerBuilder $container): void
    {
        $requiredBundles = [
            'security' => SecurityBundle::class,
        ];

        if ($container->hasParameter('league.oauth2_server.persistence.doctrine.enabled')) {
            $requiredBundles['doctrine'] = DoctrineBundle::class;
        }

        foreach ($requiredBundles as $bundleAlias => $requiredBundle) {
            if (!$container->hasExtension($bundleAlias)) {
                throw new \LogicException(\sprintf('Bundle \'%s\' needs to be enabled in your application kernel.', $requiredBundle));
            }
        }
    }

    private function configureAuthorizationServer(ContainerBuilder $container, array $config): void
    {
        $container->setParameter('league.oauth2_server.encryption_key', $config['encryption_key']);
        $container->setParameter('league.oauth2_server.encryption_key.type', $config['encryption_key_type']);

        $authorizationServer = $container
            ->findDefinition(AuthorizationServer::class)
            ->replaceArgument(3, new Definition(CryptKey::class, [
                $config['private_key'],
                $config['private_key_passphrase'],
                false,
            ]));

        if ($config['response_type_class']) {
            $authorizationServer->replaceArgument(5, new Reference($config['response_type_class']));
        }

        if ($config['enable_client_credentials_grant']) {
            $authorizationServer->addMethodCall('enableGrantType', [
                new Reference(ClientCredentialsGrant::class),
                new Definition(\DateInterval::class, [$config['access_token_ttl']]),
            ]);
        }

        if ($config['enable_password_grant']) {
            $authorizationServer->addMethodCall('enableGrantType', [
                new Reference(PasswordGrant::class),
                new Definition(\DateInterval::class, [$config['access_token_ttl']]),
            ]);
        }

        if ($config['enable_refresh_token_grant']) {
            $authorizationServer->addMethodCall('enableGrantType', [
                new Reference(RefreshTokenGrant::class),
                new Definition(\DateInterval::class, [$config['access_token_ttl']]),
            ]);
        }

        if ($config['enable_auth_code_grant']) {
            $authorizationServer->addMethodCall('enableGrantType', [
                new Reference(AuthCodeGrant::class),
                new Definition(\DateInterval::class, [$config['access_token_ttl']]),
            ]);
        }

        if ($config['enable_implicit_grant']) {
            $authorizationServer->addMethodCall('enableGrantType', [
                new Reference(ImplicitGrant::class),
                new Definition(\DateInterval::class, [$config['access_token_ttl']]),
            ]);
        }

        $this->configureGrants($container, $config);
    }

    private function configureGrants(ContainerBuilder $container, array $config): void
    {
        $container
            ->findDefinition(PasswordGrant::class)
            ->addMethodCall('setRefreshTokenTTL', [
                new Definition(\DateInterval::class, [$config['refresh_token_ttl']]),
            ])
        ;

        $container
            ->findDefinition(RefreshTokenGrant::class)
            ->addMethodCall('setRefreshTokenTTL', [
                new Definition(\DateInterval::class, [$config['refresh_token_ttl']]),
            ])
        ;

        $authCodeGrantDefinition = $container->findDefinition(AuthCodeGrant::class);
        $authCodeGrantDefinition->replaceArgument(2, new Definition(\DateInterval::class, [$config['auth_code_ttl']]))
            ->addMethodCall('setRefreshTokenTTL', [
                new Definition(\DateInterval::class, [$config['refresh_token_ttl']]),
            ])
        ;

        if (false === $config['require_code_challenge_for_public_clients']) {
            $authCodeGrantDefinition->addMethodCall('disableRequireCodeChallengeForPublicClients');
        }

        $container
            ->findDefinition(ImplicitGrant::class)
            ->replaceArgument(0, new Definition(\DateInterval::class, [$config['access_token_ttl']]))
        ;
    }

    private function configureAccessTokenSaving(LoaderInterface $loader, ContainerBuilder $container, array $config): void
    {
        if ($config['persist_access_token']) {
            $loader->load('access_token/default.php');
        } else {
            $loader->load('access_token/null.php');
        }
    }

    /**
     * @throws \Exception
     */
    private function configurePersistence(LoaderInterface $loader, ContainerBuilder $container, array $config): void
    {
        if (\count($config['persistence']) > 1) {
            throw new \LogicException('Only one persistence method can be configured at a time.');
        }

        $persistenceConfig = current($config['persistence']);
        $persistenceMethod = key($config['persistence']);

        switch ($persistenceMethod) {
            case 'in_memory':
                $loader->load('storage/in_memory.php');
                $this->configureInMemoryPersistence($container, $config);
                break;
            case 'doctrine':
                $loader->load('storage/doctrine.php');
                $this->configureDoctrinePersistence($container, $config, $persistenceConfig);
                break;
            case 'custom':
                $this->configureCustomPersistence($container, $persistenceConfig);
                break;
        }
    }

    private function configureDoctrinePersistence(ContainerBuilder $container, array $config, array $persistenceConfig): void
    {
        $entityManagerName = $persistenceConfig['entity_manager'];

        $entityManager = new Reference(
            \sprintf('doctrine.orm.%s_entity_manager', $entityManagerName)
        );

        $container
            ->findDefinition(AccessTokenManager::class)
            ->replaceArgument(0, $entityManager)
            ->replaceArgument(1, $config['authorization_server']['persist_access_token'])
        ;

        $container
            ->findDefinition(ClientManager::class)
            ->replaceArgument(0, $entityManager)
            ->replaceArgument(2, $config['client']['classname'])
        ;

        $container
            ->findDefinition(RefreshTokenManager::class)
            ->replaceArgument(0, $entityManager)
        ;

        $container
            ->findDefinition(AuthorizationCodeManager::class)
            ->replaceArgument(0, $entityManager)
        ;

        $container
            ->findDefinition(DoctrineCredentialsRevoker::class)
            ->replaceArgument(0, $entityManager)
        ;

        $container
            ->findDefinition(Driver::class)
            ->replaceArgument(0, $config['client']['classname'])
            ->replaceArgument(1, $config['authorization_server']['persist_access_token'])
            ->replaceArgument(2, $persistenceConfig['table_prefix'])
        ;

        $container->setParameter('league.oauth2_server.persistence.doctrine.enabled', true);
        $container->setParameter('league.oauth2_server.persistence.doctrine.manager', $entityManagerName);
    }

    private function configureInMemoryPersistence(ContainerBuilder $container, array $config): void
    {
        $container
            ->findDefinition(InMemoryAccessTokenManager::class)
            ->replaceArgument(0, $config['authorization_server']['persist_access_token'])
        ;
        $container->setParameter('league.oauth2_server.persistence.in_memory.enabled', true);
    }

    private function configureCustomPersistence(ContainerBuilder $container, array $persistenceConfig): void
    {
        $container->setAlias(ClientManagerInterface::class, $persistenceConfig['client_manager']);
        $container->setAlias(AccessTokenManagerInterface::class, $persistenceConfig['access_token_manager']);
        $container->setAlias(RefreshTokenManagerInterface::class, $persistenceConfig['refresh_token_manager']);
        $container->setAlias(AuthorizationCodeManagerInterface::class, $persistenceConfig['authorization_code_manager']);
        $container->setAlias(CredentialsRevokerInterface::class, $persistenceConfig['credentials_revoker']);

        $container->setParameter('league.oauth2_server.persistence.custom.enabled', true);
    }

    private function configureResourceServer(ContainerBuilder $container, array $config): void
    {
        $container
            ->findDefinition(ResourceServer::class)
            ->replaceArgument(1, new Definition(CryptKey::class, [
                $config['public_key'],
                null,
                false,
            ]))
        ;
    }

    /**
     * @param mixed[] $config
     */
    private function configureOpenIdConnect(PhpFileLoader $loader, ContainerBuilder $container, array $config): void
    {
        $oidc = $config['openid_connect'];
        $container->setParameter('league.oauth2_server.openid_connect.enabled', $oidc['enabled']);
        if (!$oidc['enabled']) {
            return;
        }
        $loader->load('openid_connect.php');
        $container->setParameter('league.oauth2_server.openid_connect.issuer', rtrim((string) $oidc['issuer'], '/'));
        $container->setParameter('league.oauth2_server.openid_connect.signing_algorithm', $oidc['signing_algorithm']);
        $container->setParameter('league.oauth2_server.openid_connect.id_token_ttl', $oidc['id_token_ttl']);
        $container->setParameter('league.oauth2_server.openid_connect.key_file', $oidc['key_file']);
        $container->setParameter('league.oauth2_server.openid_connect.key_grace_period', $oidc['key_grace_period']);
        $container->setParameter('league.oauth2_server.openid_connect.key_rotation_days', $oidc['key_rotation_days']);
        $container->setParameter('league.oauth2_server.openid_connect.email_verified', $oidc['email_verified']);
        if (null !== $oidc['key_store']) {
            $container->setAlias(KeyStoreInterface::class, $oidc['key_store']);
        }
        if (null !== $oidc['claims_provider']) {
            $container->setAlias(ClaimsProviderInterface::class, $oidc['claims_provider']);
        }
        $container->findDefinition(GrantStore::class)->replaceArgument(0, new Reference($oidc['grant_cache_pool']));

        $grantTypes = [];
        $server = $config['authorization_server'];
        foreach (['enable_auth_code_grant' => 'authorization_code', 'enable_refresh_token_grant' => 'refresh_token',
            'enable_client_credentials_grant' => 'client_credentials', 'enable_password_grant' => 'password',
            'enable_implicit_grant' => 'implicit'] as $setting => $grantType) {
            if (!empty($server[$setting])) {
                $grantTypes[] = $grantType;
            }
        }
        $container->findDefinition(DiscoveryController::class)
            ->replaceArgument(2, $config['scopes']['available'])
            ->replaceArgument(3, $grantTypes);

        // the token response carries the ID token, unless the application set a response type of its own
        if (!$server['response_type_class']) {
            $container->findDefinition(AuthorizationServer::class)->replaceArgument(5, new Reference(IdTokenResponse::class));
        }
    }

    private function configureScopes(ContainerBuilder $container, array $scopes): void
    {
        $availableScopes = $scopes['available'];
        $defaultScopes = $scopes['default'];

        if ([] !== $invalidDefaultScopes = array_diff($defaultScopes, $availableScopes)) {
            throw new \LogicException(\sprintf('Invalid default scopes "%s" for path "league_oauth2_server.scopes.default". Permissible values: "%s"', implode('", "', $invalidDefaultScopes), implode('", "', $availableScopes)));
        }

        $container->setParameter('league.oauth2_server.scopes.default', $defaultScopes);

        $scopeManager = $container->findDefinition(ScopeManagerInterface::class);
        foreach ($availableScopes as $scope) {
            $scopeManager->addMethodCall('save', [
                new Definition(ScopeModel::class, [$scope]),
            ]);
        }
    }
}
