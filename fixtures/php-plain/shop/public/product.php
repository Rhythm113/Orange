<?php
/*
 * Orange fixture php-plain/shop: CTX-1 twice. The id is escaped for a
 * quoted string but used as a number; the back link is HTML-encoded but
 * lands in an href, where a javascript: URL still runs. The sku and the
 * search box are the safe look-alikes (right sanitizer for the context).
 * Author: Rhythm113
 */
require_once __DIR__ . '/../inc/functions.php';
require_once __DIR__ . '/../inc/db.php';

$id = $_GET['id'] ?? '0';
$sku = $_GET['sku'] ?? '';
$product = $sku !== '' ? find_by_sku($db, $sku) : find_product($db, $id);
$back = $_GET['back'] ?? '/index.php';
?>
<h1><?= h($product['name'] ?? 'Not found') ?></h1>
<form><input name="q" value="<?= h($_GET['q'] ?? '') ?>"></form>
<a href="<?= h($back) ?>">Back</a>
