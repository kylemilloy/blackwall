<?php

declare(strict_types=1);

use Pest\Rector\Set\PestSetList;
use Rector\Caching\ValueObject\Storage\FileCacheStorage;
use Rector\Config\RectorConfig;

return RectorConfig::configure()
    ->withSets([
        PestSetList::CODING_STYLE,
    ])
    ->withImportNames(removeUnusedImports: true)
    ->withCache(cacheDirectory: '.cache/rector', cacheClass: FileCacheStorage::class)
    ->withPaths([
        __DIR__.'/src',
        __DIR__.'/tests',
    ])
    ->withPreparedSets(
        deadCode: true,
        codeQuality: true,
        typeDeclarations: true,
        privatization: true,
        codingStyle: true,
    )
    ->withPhpSets();
