<?php
/*
 * Orange fixture php-plain/shop: included by reports/monthly.php; uses the
 * includer's $month in a query (SQLI-1 through an include).
 * Author: Rhythm113
 */
$res = mysqli_query($db, "SELECT * FROM orders WHERE month = '" . $month . "'");
$rows = mysqli_fetch_all($res, MYSQLI_ASSOC);
