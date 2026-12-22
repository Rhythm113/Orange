<?php
/*
 * Orange fixture php-plain/shop: safe look-alike of prefs.php; no object can
 * be created (D53).
 * Author: Rhythm113
 */
require_once __DIR__ . '/../inc/functions.php';

$prefs = isset($_COOKIE['prefs']) ? unserialize($_COOKIE['prefs'], ['allowed_classes' => false]) : [];
$theme = is_array($prefs) ? ($prefs['theme'] ?? 'light') : gettype($prefs);
echo '<p>Theme: ' . h($theme) . '</p>';
