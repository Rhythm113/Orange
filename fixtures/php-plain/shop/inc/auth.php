<?php
/*
 * Orange fixture php-plain/shop: session and login checks, outside the
 * web root.
 * Author: Rhythm113
 */
session_start();

function require_login()
{
    if (empty($_SESSION['uid'])) {
        header('Location: /login.php');
        exit;
    }
}

function require_admin()
{
    require_login();
    if (($_SESSION['role'] ?? '') !== 'admin') {
        http_response_code(403);
        exit;
    }
}

function is_logged_in()
{
    return !empty($_SESSION['uid']);
}

function check_login($user, $pass)
{
    global $db;
    $stmt = mysqli_prepare($db, 'SELECT id, role, hash FROM users WHERE name = ?');
    mysqli_stmt_bind_param($stmt, 's', $user);
    mysqli_stmt_execute($stmt);
    $row = mysqli_fetch_assoc(mysqli_stmt_get_result($stmt));
    return ($row && password_verify($pass, $row['hash'])) ? $row : false;
}
