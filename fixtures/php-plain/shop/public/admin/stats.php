<?php
/*
 * Orange fixture php-plain/shop: BAC-4. An admin page that checks only the
 * login, not a role.
 * Author: Rhythm113
 */
require_once __DIR__ . '/../../inc/functions.php';
require_once __DIR__ . '/../../inc/auth.php';
require_once __DIR__ . '/../../inc/db.php';
require_login();

$users = list_users($db, 1);
echo '<p>' . count($users) . ' users</p>';
