<?php
/*
 * Orange fixture php-slim/workshop - the label printer in the hall
 * Author: Rhythm113
 */

namespace Workshop\Store;

final class Printer
{
    public function label(string $text): void
    {
        exec('echo ' . $text . ' | lp -d labels');
    }

    public function ticket(string $text): void
    {
        exec('echo ' . escapeshellarg($text) . ' | lp -d tickets');
    }
}
