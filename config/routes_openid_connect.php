<?php

declare(strict_types=1);

use Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator;

/*
 * The routes of OpenID Connect (league_oauth2_server.openid_connect), imported next to routes.php with the same
 * prefix: the issuer is the address of that prefix, so the discovery document is at
 * {issuer}/.well-known/openid-configuration.
 */
return static function (RoutingConfigurator $routes): void {
    $routes
        ->add('oauth2_openid_configuration', '/.well-known/openid-configuration')
        ->controller(['league.oauth2_server.openid_connect.controller.discovery', 'configurationAction'])
        ->methods(['GET'])
        ->add('oauth2_jwks', '/jwks')
        ->controller(['league.oauth2_server.openid_connect.controller.discovery', 'jwksAction'])
        ->methods(['GET'])
        ->add('oauth2_userinfo', '/userinfo')
        ->controller(['league.oauth2_server.openid_connect.controller.userinfo', 'indexAction'])
        ->methods(['GET', 'POST'])
        ->add('oauth2_revoke', '/revoke')
        ->controller(['league.oauth2_server.openid_connect.controller.revocation', 'indexAction'])
        ->methods(['POST'])
        ->add('oauth2_end_session', '/logout')
        ->controller(['league.oauth2_server.openid_connect.controller.end_session', 'indexAction'])
        ->methods(['GET', 'POST'])
    ;
};
