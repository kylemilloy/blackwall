<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Drivers;

use Blackwall\Blackwall\Blocklists\CacheBlocklist;
use Blackwall\Blackwall\Contracts\Blocklist;
use Blackwall\Blackwall\Contracts\Driver;
use Blackwall\Blackwall\Contracts\Store;

/**
 * Fastest, but clearing the cache lets everyone back in. All servers must share it.
 */
final readonly class CacheDriver implements Driver
{
    public function __construct(private Store $store) {}

    public function blocklist(): Blocklist
    {
        return new CacheBlocklist($this->store);
    }

    public function store(): Store
    {
        return $this->store;
    }
}
