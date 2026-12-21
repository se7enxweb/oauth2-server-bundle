# OAuth2 Server Bundle

![Unit tests status](https://github.com/thephpleague/oauth2-server-bundle/workflows/unit%20tests/badge.svg)
![Coding standards status](https://github.com/thephpleague/oauth2-server-bundle/workflows/coding%20standards/badge.svg)
[![Type Coverage](https://shepherd.dev/github/thephpleague/oauth2-server-bundle/coverage.svg)](https://shepherd.dev/github/thephpleague/oauth2-server-bundle)
[![Latest Stable Version](https://poser.pugx.org/league/oauth2-server-bundle/v/stable)](https://packagist.org/packages/league/oauth2-server-bundle)

OAuth2ServerBundle is a Symfony bundle integrating the [oauth2-server](https://github.com/thephpleague/oauth2-server) library into Symfony applications.

This is the 7x edition, `se7enxweb/oauth2-server-bundle`, maintained for Exponential Platform: the bundle of
thephpleague (MIT) with [OpenID Connect 1.0](docs/openid-connect.md) added (ID tokens, discovery, JWKS with key
rotation, userinfo, end session, token revocation). One branch per platform line: `4.6` (Symfony 5.4), `5.x`
(Symfony 7.4) and `6.x` (Symfony 8); releases are four-part (`v4.6.0.1`, `v5.0.0.1`, `v6.0.0.1`) so they never
collide with the tags of the original bundle.

Replacement of trikoder/oauth2-bundle made in coordination with [trikoder](https://github.com/trikoder) and [Symfony](https://github.com/symfony/symfony) core team members in order to improve its maintenance, keep it in sync with Symfony developments and reduce the friction that vendor-overdiversification causes to end users.

## Versions

> [!WARNING]
> The `1.x` branch is in maintenance mode and only receives bug fixes.

Active development happens on the `2.x` branch, which targets the next major release. Please submit new features there.

When upgrading from 1.1 to 1.2, follow the [UPGRADE guide](https://github.com/thephpleague/oauth2-server-bundle/blob/1.x/UPGRADE-1.x.md), which lists the deprecations to address before moving to 2.0.

## Quick Start

1. Require the bundle using Composer:

    ```sh
    composer require se7enxweb/oauth2-server-bundle
    ```

2. Require Doctrine to use it as persistence layer:

    ```sh
    composer require doctrine/doctrine-bundle doctrine/orm
    ```

## Documentation

The docs [can be found in the `docs/` directory](docs/index.md) of this repository.

## License
See the [LICENSE](LICENSE) file for copyrights and limitations (MIT).
