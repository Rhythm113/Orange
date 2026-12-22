<?php
/*
 * Orange fixture php-plain/shop: safe look-alike for PATH-1; basename()
 * keeps the request inside the files folder.
 * Author: Rhythm113
 */
$name = $_GET['name'] ?? 'readme.txt';
header('Content-Type: text/plain');
readfile(__DIR__ . '/../../files/' . basename($name));
