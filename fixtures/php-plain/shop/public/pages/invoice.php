<?php
/*
 * Orange fixture php-plain/shop: a page behind the front controller. Not
 * an endpoint (D16); its id parameter joins index.php as optional.
 * Author: Rhythm113
 */
$id = (int) $_GET['id'];
$inv = get_invoice($db, $id);
if (!$inv) {
    http_response_code(404);
    exit;
}
echo '<h1>Invoice ' . h($inv['number']) . '</h1>';
