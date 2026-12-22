<?php
/*
 * Orange fixture php-plain/shop: safe look-alike of calc.php; the input must
 * be a number before it reaches eval() (D53).
 * Author: Rhythm113
 */
require_once __DIR__ . '/../../inc/functions.php';

$a = $_GET['a'] ?? '0';
if (!is_numeric($a)) {
    http_response_code(400);
    exit;
}
$result = eval('return ' . $a . ' * 2;');
echo h($result);
