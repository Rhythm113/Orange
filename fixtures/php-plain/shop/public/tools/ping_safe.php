<?php
/*
 * Orange fixture php-plain/shop: safe look-alike of ping.php; the host is
 * quoted for the shell.
 * Author: Rhythm113
 */
require_once __DIR__ . '/../../inc/functions.php';

$host = $_GET['host'] ?? '127.0.0.1';
$output = shell_exec('ping -c 1 ' . escapeshellarg($host));
echo '<pre>' . h($output) . '</pre>';
