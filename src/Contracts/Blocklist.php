<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Contracts;

use Blackwall\Blackwall\Block;

interface Blocklist
{
    /**
     * True when any of these clients has a block that has not expired.
     */
    public function contains(string ...$clients): bool;

    public function add(Block $block): void;

    public function remove(string $client): void;
}
