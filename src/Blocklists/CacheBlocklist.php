<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Blocklists;

use Blackwall\Blackwall\Block;
use Blackwall\Blackwall\Contracts\Blocklist;
use Blackwall\Blackwall\Contracts\Store;

/**
 * Fastest, but clearing the cache lets everyone back in.
 */
final readonly class CacheBlocklist implements Blocklist
{
    public function __construct(private Store $store) {}

    public function contains(string ...$clients): bool
    {
        return array_any($clients, fn (string $client): bool => $this->store->has("blocked:{$client}"));
    }

    public function add(Block $block): void
    {
        $this->store->add("blocked:{$block->client}", max(1, $block->expiresAt - time()));
    }

    public function remove(string $client): void
    {
        $this->store->forget("blocked:{$client}");
    }
}
