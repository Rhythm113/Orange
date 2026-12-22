<?php
/*
 * Orange fixture php-plain/shop: guarded sibling for BAC-3 (safe). The
 * guard is reached through a predicate function (D42).
 * Author: Rhythm113
 */
require_once __DIR__ . '/../../inc/functions.php';
require_once __DIR__ . '/../../inc/auth.php';
require_once __DIR__ . '/../../inc/db.php';
require_post();
if (!is_logged_in()) {
    http_response_code(401);
    exit;
}

set_password($db, $_SESSION['uid'], $_POST['password']);
header('Location: /index.php?page=account');
