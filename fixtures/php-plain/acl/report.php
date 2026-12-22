<?php
/*
 * Orange fixture php-plain/acl: a guard Orange cannot read by itself. Without
 * orange.toml the endpoint's auth is unknown; with it, the staff role
 * (D42, D46).
 * Author: Rhythm113
 */
require __DIR__ . '/lib.php';
must_be_staff();

echo staff_report($_GET['month'] ?? 'this');
