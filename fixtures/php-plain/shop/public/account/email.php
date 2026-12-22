<?php
/*
 * Orange fixture php-plain/shop: BAC-3. Changes a user's email with no
 * login check, while every other page in account/ has one.
 * Author: Rhythm113
 */
require_once __DIR__ . '/../../inc/functions.php';
require_once __DIR__ . '/../../inc/db.php';
require_post();

set_email($db, (int) $_POST['user_id'], $_POST['email']);
header('Location: /index.php?page=account');
