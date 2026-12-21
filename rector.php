<?php

declare(strict_types=1);

use Rector\Config\RectorConfig;
use Rector\ValueObject\PhpVersion;

return RectorConfig::configure()
    ->withPaths([
        __DIR__ . '/config',
        __DIR__ . '/src',
        __DIR__ . '/tests',
    ])
    // the code stays on the PHP 8.1 level of the original bundle (the package needs 8.2 because of its dependencies)
    ->withPhpSets(php81: true)
    ->withPhpVersion(PhpVersion::PHP_81)
    // ->withCodeQualityLevel(0)
    ->withPreparedSets(typeDeclarations: true, deadCode: true)
    ->withComposerBased(symfony: true, phpunit: true, doctrine: true)
;
