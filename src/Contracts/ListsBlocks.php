<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Contracts;

use Blackwall\Blackwall\Block;

/**
 * For blocklists that can show what they hold. A cache cannot.
 */
interface ListsBlocks
{
    /**
     * @return list<Block>
     */
    public function all(): array;
}
