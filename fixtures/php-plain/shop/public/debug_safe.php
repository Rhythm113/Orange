<?php
/*
 * Orange fixture php-plain/shop: safe look-alike of debug.php; every field
 * is encoded.
 * Author: Rhythm113
 */
require_once __DIR__ . '/../inc/functions.php';

foreach ($_POST as $key => $value) {
    echo h($key) . ' = ' . h($value) . '<br>';
}
