<?php
/*
 * Orange fixture php-plain/shop: a page behind the front controller. The
 * front controller checks the login before including it, but the page
 * itself has no guard, so /pages/invoice.php can be requested directly
 * (BAC-5, D39) and is an endpoint of its own. It loads its own helpers,
 * so a direct request runs.
 * Author: Rhythm113
 */
require_once __DIR__ . '/../../inc/functions.php';
require_once __DIR__ . '/../../inc/db.php';

$id = (int) $_GET['id'];
$inv = get_invoice($db, $id);
if (!$inv) {
    http_response_code(404);
    exit;
}
echo '<h1>Invoice ' . h($inv['number']) . '</h1>';
