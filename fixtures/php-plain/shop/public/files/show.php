<?php
/*
 * Orange fixture php-plain/shop: PATH-1 through a helper; read_doc() joins
 * the name to the files folder as it is.
 * Author: Rhythm113
 */
require_once __DIR__ . '/../../inc/functions.php';

$doc = $_GET['doc'] ?? 'readme.txt';
echo '<pre>' . h(read_doc($doc)) . '</pre>';
