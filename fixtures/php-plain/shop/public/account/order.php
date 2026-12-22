<?php
/*
 * Orange fixture php-plain/shop: IDOR-1. Any logged-in user can read any
 * order by its id.
 * Author: Rhythm113
 */
require_once __DIR__ . '/../../inc/functions.php';
require_once __DIR__ . '/../../inc/auth.php';
require_once __DIR__ . '/../../inc/db.php';
require_login();

$id = (int) ($_GET['id'] ?? 0);
$order = get_order($db, $id);
echo '<p>' . h($order['note'] ?? 'No such order') . '</p>';
