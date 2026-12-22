<?php
/*
 * Orange fixture php-codeigniter3/campus - a plain PHP page beside the framework, read by
 * the php-plain pack: a front controller that checks the login
 * Author: Rhythm113
 */

session_start();
if (!isset($_SESSION['user_id'])) {
    header('Location: /login');
    exit;
}
$page = $_GET['page'] ?? 'summary';
switch ($page) {
    case 'summary':
        include __DIR__ . '/pages/summary.php';
        break;
}
