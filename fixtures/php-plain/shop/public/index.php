<?php
/*
 * Orange fixture php-plain/shop: the front controller (D16). One endpoint;
 * the pages it includes are not endpoints of their own, and their
 * parameters join this one as optional. The invoice page is guarded here
 * only, so it can be requested directly (BAC-5, D39); the account page
 * refuses a direct request (safe look-alike).
 * Author: Rhythm113
 */
define('SHOP_APP', true);
require_once __DIR__ . '/../inc/functions.php';
require_once __DIR__ . '/../inc/db.php';

$page = $_GET['page'] ?? 'home';

include __DIR__ . '/partials/header.php';

switch ($page) {
    case 'home':
        include __DIR__ . '/pages/home.php';
        break;
    case 'invoice':
        require_once __DIR__ . '/../inc/auth.php';
        require_login();
        include __DIR__ . '/pages/invoice.php';
        break;
    case 'account':
        require_once __DIR__ . '/../inc/auth.php';
        require_login();
        include __DIR__ . '/pages/account.php';
        break;
    case 'search':
        include 'pages/search.php';
        break;
    default:
        http_response_code(404);
        echo 'Not found';
}

include __DIR__ . '/partials/footer.php';
