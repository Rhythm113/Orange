<?php
/*
 * Orange fixture php-plain/shop: safe look-alike of out.php; the target
 * stays on this site and the value is only a page name.
 * Author: Rhythm113
 */
header('Location: /index.php?page=' . urlencode($_GET['to'] ?? 'home'));
exit;
