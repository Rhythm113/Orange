<?php
/*
 * Orange fixture php-plain/shop: SQLI-1 through an include. The month is
 * read here and used by the included query file, in the same scope.
 * Author: Rhythm113
 */
require_once __DIR__ . '/../../inc/functions.php';
require_once __DIR__ . '/../../inc/db.php';

$month = $_GET['month'] ?? '2026-01';
require __DIR__ . '/../../inc/report_query.php';

echo '<p>' . count($rows) . ' orders in ' . h($month) . '</p>';
