<?php
/*
 * Orange fixture php-slim/workshop - saved baskets
 * Author: Rhythm113
 */

namespace Workshop\Store;

final class Baskets
{
    public function open(string $saved): array
    {
        $items = unserialize($saved);
        return is_array($items) ? $items : [];
    }
}
