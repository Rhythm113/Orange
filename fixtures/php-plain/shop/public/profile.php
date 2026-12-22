<?php
/*
 * Orange fixture php-plain/shop: POST only through require_post(), a
 * negative check in a function (D23). A file upload makes the body
 * multipart.
 * Author: Rhythm113
 */
require_once __DIR__ . '/../inc/functions.php';
require_once __DIR__ . '/../inc/auth.php';
require_login();
require_post();

$name = trim($_POST['display_name']);
$theme = isset($_COOKIE['theme']) ? $_COOKIE['theme'] : 'light';

if (!empty($_FILES['avatar']['name'])) {
    move_uploaded_file($_FILES['avatar']['tmp_name'], __DIR__ . '/uploads/' . $_FILES['avatar']['name']);
}

header('Location: /index.php');
