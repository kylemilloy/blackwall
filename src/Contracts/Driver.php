<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Contracts;

/**
 * Keeps everything Blackwall remembers in one place: the blocked clients and the counters.
 */
interface Driver
{
    public function blocklist(): Blocklist;

    public function store(): Store;
}
