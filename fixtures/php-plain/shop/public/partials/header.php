<?php
/*
 * Orange fixture php-plain/shop: a partial. Included by pages and reads no
 * request input itself, so it is not an endpoint (D22).
 * Author: Rhythm113
 */
$lang = current_lang();
?>
<!doctype html>
<html lang="<?= h($lang) ?>">
<body>
<?php include __DIR__ . '/nav.php'; ?>
