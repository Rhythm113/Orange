<?php
/*
 * Orange fixture php-plain/shop: RCE-1. The host goes into a shell command
 * as it is.
 * Author: Rhythm113
 */
require_once __DIR__ . '/../../inc/functions.php';

$host = $_GET['host'] ?? '127.0.0.1';
$output = shell_exec('ping -c 1 ' . $host);
echo '<pre>' . h($output) . '</pre>';
