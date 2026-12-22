<?php
/*
 * Orange fixture php-plain/shop: a page behind the front controller's
 * login check that also refuses a direct request, so BAC-5 must not fire
 * (safe look-alike of pages/invoice.php).
 * Author: Rhythm113
 */
defined('SHOP_APP') or die('No direct access');

$tab = $_GET['tab'] ?? 'overview';
echo '<h1>Your account</h1><p>' . h($tab) . '</p>';
