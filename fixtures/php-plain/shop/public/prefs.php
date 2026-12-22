<?php
/*
 * Orange fixture php-plain/shop: DESER-1 through a cookie.
 * Author: Rhythm113
 */
require_once __DIR__ . '/../inc/functions.php';

$prefs = isset($_COOKIE['prefs']) ? unserialize($_COOKIE['prefs']) : [];
$theme = is_array($prefs) ? ($prefs['theme'] ?? 'light') : gettype($prefs);
echo '<p>Theme: ' . h($theme) . '</p>';
