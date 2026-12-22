<?php
/*
 * Orange fixture php-plain/shop: BAC-1. The login check redirects but does
 * not exit, so the export still runs for anonymous users.
 * Author: Rhythm113
 */
require_once __DIR__ . '/../inc/db.php';
session_start();

if (empty($_SESSION['uid'])) {
    header('Location: /login.php');
}

$status = $_GET['status'] ?? 'open';
$rows = list_orders($db, $status);
file_put_contents(__DIR__ . '/../exports/orders.csv', json_encode($rows));
echo 'Exported ' . count($rows) . ' orders';
