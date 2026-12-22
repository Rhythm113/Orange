<?php
/*
 * Orange fixture php-plain/shop: RCE-1 through eval().
 * Author: Rhythm113
 */
require_once __DIR__ . '/../../inc/functions.php';

$expr = $_GET['expr'] ?? '1 + 1';
$result = eval('return ' . $expr . ';');
echo h($result);
