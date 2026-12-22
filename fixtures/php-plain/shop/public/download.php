<?php
/*
 * Orange fixture php-plain/shop: a header parameter and filter_input
 * (D25).
 * Author: Rhythm113
 */
require_once __DIR__ . '/../inc/functions.php';

$key = $_SERVER['HTTP_X_API_KEY'] ?? '';
if ($key !== getenv('SHOP_DOWNLOAD_KEY')) {
    http_response_code(403);
    exit;
}

$name = filter_input(INPUT_GET, 'name');
header('Content-Type: application/octet-stream');
readfile(__DIR__ . '/../files/' . $name);
