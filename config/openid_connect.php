<?php

declare(strict_types=1);

namespace Symfony\Component\DependencyInjection\Loader\Configurator;

use League\Bundle\OAuth2ServerBundle\Command\OpenIdKeysCommand;
use League\Bundle\OAuth2ServerBundle\Manager\AccessTokenManagerInterface;
use League\Bundle\OAuth2ServerBundle\Manager\ClientManagerInterface;
use League\Bundle\OAuth2ServerBundle\Manager\RefreshTokenManagerInterface;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\ClaimsProviderInterface;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\Controller\DiscoveryController;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\Controller\EndSessionController;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\Controller\RevocationController;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\Controller\UserInfoController;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\DefaultClaimsProvider;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\EventListener\AuthorizationPromptListener;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\EventListener\AuthTimeListener;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\FileKeyStore;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\GrantContext;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\GrantStore;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\IdTokenIssuer;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\IdTokenResponse;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\KeyStoreInterface;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\RefreshTokenDecrypter;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\Repository\AccessTokenRepository;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\Repository\AuthCodeRepository;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\Repository\RefreshTokenRepository;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\SigningKeys;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\ResourceServer;
use Symfony\Component\Security\Http\Event\InteractiveLoginEvent;

/*
 * OpenID Connect 1.0 (league_oauth2_server.openid_connect.enabled), loaded by LeagueOAuth2ServerExtension.
 */
return static function (ContainerConfigurator $container): void {
    $container->services()
        ->set('league.oauth2_server.openid_connect.key_store', FileKeyStore::class)
            ->args([param('league.oauth2_server.openid_connect.key_file'), param('league.oauth2_server.encryption_key')])
        ->alias(KeyStoreInterface::class, 'league.oauth2_server.openid_connect.key_store')

        ->set('league.oauth2_server.openid_connect.signing_keys', SigningKeys::class)
            ->factory([SigningKeys::class, 'fromStore'])
            ->args([
                service(KeyStoreInterface::class),
                param('league.oauth2_server.openid_connect.key_grace_period'),
                param('league.oauth2_server.openid_connect.key_rotation_days'),
            ])
        ->alias(SigningKeys::class, 'league.oauth2_server.openid_connect.signing_keys')

        ->set('league.oauth2_server.openid_connect.id_token_issuer', IdTokenIssuer::class)
            ->args([
                param('league.oauth2_server.openid_connect.issuer'),
                param('league.oauth2_server.openid_connect.signing_algorithm'),
                param('league.oauth2_server.openid_connect.id_token_ttl'),
                service(SigningKeys::class),
            ])
        ->alias(IdTokenIssuer::class, 'league.oauth2_server.openid_connect.id_token_issuer')

        ->set('league.oauth2_server.openid_connect.grant_store', GrantStore::class)
            ->args([service('cache.app')])
        ->alias(GrantStore::class, 'league.oauth2_server.openid_connect.grant_store')

        ->set('league.oauth2_server.openid_connect.grant_context', GrantContext::class)
            ->tag('kernel.reset', ['method' => 'reset'])
        ->alias(GrantContext::class, 'league.oauth2_server.openid_connect.grant_context')

        ->set('league.oauth2_server.openid_connect.claims_provider', DefaultClaimsProvider::class)
            ->args([param('kernel.secret'), param('league.oauth2_server.openid_connect.email_verified')])
        ->alias(ClaimsProviderInterface::class, 'league.oauth2_server.openid_connect.claims_provider')

        ->set('league.oauth2_server.openid_connect.id_token_response', IdTokenResponse::class)
            ->args([service(IdTokenIssuer::class), service(GrantContext::class), service(GrantStore::class)])
        ->alias(IdTokenResponse::class, 'league.oauth2_server.openid_connect.id_token_response')

        ->set('league.oauth2_server.openid_connect.refresh_token_decrypter', RefreshTokenDecrypter::class)
        ->alias(RefreshTokenDecrypter::class, 'league.oauth2_server.openid_connect.refresh_token_decrypter')

        // the repositories keep nonce, auth_time and claims with the grants
        ->set('league.oauth2_server.openid_connect.repository.auth_code', AuthCodeRepository::class)
            ->decorate('league.oauth2_server.repository.auth_code')
            ->args([
                service('.inner'),
                service(GrantStore::class),
                service(GrantContext::class),
                service('request_stack'),
                service('security.token_storage'),
                service(ClaimsProviderInterface::class),
            ])
        ->set('league.oauth2_server.openid_connect.repository.access_token', AccessTokenRepository::class)
            ->decorate('league.oauth2_server.repository.access_token')
            ->args([service('.inner'), service(GrantStore::class), service(GrantContext::class)])
        ->set('league.oauth2_server.openid_connect.repository.refresh_token', RefreshTokenRepository::class)
            ->decorate('league.oauth2_server.repository.refresh_token')
            ->args([service('.inner'), service(GrantStore::class), service(GrantContext::class)])

        ->set('league.oauth2_server.openid_connect.listener.auth_time', AuthTimeListener::class)
            ->tag('kernel.event_listener', ['event' => InteractiveLoginEvent::class])
        ->set('league.oauth2_server.openid_connect.listener.prompt', AuthorizationPromptListener::class)
            ->args([service(ClientManagerInterface::class), service('security.untracked_token_storage')])
            // before the firewall (8)
            ->tag('kernel.event_listener', ['event' => 'kernel.request', 'priority' => 9])

        ->set('league.oauth2_server.openid_connect.controller.discovery', DiscoveryController::class)
            ->args([service(IdTokenIssuer::class), service('router'), [], []])
            ->tag('controller.service_arguments')
        ->alias(DiscoveryController::class, 'league.oauth2_server.openid_connect.controller.discovery')

        ->set('league.oauth2_server.openid_connect.controller.userinfo', UserInfoController::class)
            ->args([service(ResourceServer::class), service('league.oauth2_server.factory.psr_http'), service(GrantStore::class)])
            ->tag('controller.service_arguments')
        ->alias(UserInfoController::class, 'league.oauth2_server.openid_connect.controller.userinfo')

        ->set('league.oauth2_server.openid_connect.controller.revocation', RevocationController::class)
            ->args([
                service(ClientManagerInterface::class),
                service(AccessTokenManagerInterface::class),
                service(RefreshTokenManagerInterface::class),
                service(ResourceServer::class),
                service('league.oauth2_server.factory.psr_http'),
                service(RefreshTokenDecrypter::class),
                service(ClientRepositoryInterface::class),
            ])
            ->tag('controller.service_arguments')
        ->alias(RevocationController::class, 'league.oauth2_server.openid_connect.controller.revocation')

        ->set('league.oauth2_server.openid_connect.controller.end_session', EndSessionController::class)
            ->args([service(IdTokenIssuer::class), service(ClientManagerInterface::class), service('security.token_storage'), service(ClaimsProviderInterface::class)])
            ->tag('controller.service_arguments')
        ->alias(EndSessionController::class, 'league.oauth2_server.openid_connect.controller.end_session')

        ->set('league.oauth2_server.command.openid_keys', OpenIdKeysCommand::class)
            ->args([service(SigningKeys::class), param('league.oauth2_server.openid_connect.signing_algorithm')])
            ->tag('console.command', ['command' => 'league:oauth2-server:openid-keys'])
        ->alias(OpenIdKeysCommand::class, 'league.oauth2_server.command.openid_keys')
    ;
};
