<?php
/*
 * Orange fixture php-plain/shop: configuration, outside the web root.
 * Author: Rhythm113
 */
define('DB_HOST', getenv('SHOP_DB_HOST') ?: 'localhost');
define('DB_NAME', 'shop');
$db = mysqli_connect(DB_HOST, 'shop', getenv('SHOP_DB_PASS'), DB_NAME);
