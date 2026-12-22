<?php
/*
 * Orange fixture php-plain/shop: safe look-alike of order.php; the lookup
 * also filters by the session user (D56).
 * Author: Rhythm113
 */
require_once __DIR__ . '/../../inc/functions.php';
require_once __DIR__ . '/../../inc/auth.php';
require_once __DIR__ . '/../../inc/db.php';
require_login();

$id = (int) ($_GET['id'] ?? 0);
$order = get_order_for_user($db, $id, $_SESSION['uid']);
echo '<p>' . h($order['note'] ?? 'No such order') . '</p>';
