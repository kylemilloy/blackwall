<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Drivers;

use Blackwall\Blackwall\Blocklists\FileBlocklist;
use Blackwall\Blackwall\Contracts\Blocklist;
use Blackwall\Blackwall\Contracts\Driver;
use Blackwall\Blackwall\Contracts\Store;
use Blackwall\Blackwall\Stores\FileStore;

/**
 * Needs no database or cache. Each server keeps its own files, so use it for a single server.
 */
final readonly class FileDriver implements Driver
{
    /**
     * @param  string  $directory  Keep it outside the web root.
     */
    public function __construct(
        private string $directory,
        private string $prefix = '',
    ) {}

    public function blocklist(): Blocklist
    {
        return new FileBlocklist("{$this->directory}/{$this->prefix}blocks");
    }

    public function store(): Store
    {
        return new FileStore("{$this->directory}/{$this->prefix}counters");
    }
}
