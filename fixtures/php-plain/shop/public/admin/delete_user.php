<?php
/*
 * Orange fixture php-plain/shop: BAC-2. The user is deleted before the
 * admin check runs.
 * Author: Rhythm113
 */
require_once __DIR__ . '/../../inc/functions.php';
require_once __DIR__ . '/../../inc/auth.php';
require_once __DIR__ . '/../../inc/db.php';
require_post();

$userId = (int) $_POST['user_id'];
delete_user($db, $userId);
require_admin();

header('Location: /admin/users.php');
