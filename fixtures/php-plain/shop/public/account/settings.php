<?php
/*
 * Orange fixture php-plain/shop: guarded sibling for BAC-3 (safe).
 * Author: Rhythm113
 */
require_once __DIR__ . '/../../inc/functions.php';
require_once __DIR__ . '/../../inc/auth.php';
require_once __DIR__ . '/../../inc/db.php';
require_login();
require_post();

update_setting($db, $_SESSION['uid'], $_POST['theme']);
header('Location: /index.php?page=account');
