<?php
/*
 * Orange fixture php-plain/shop: safe look-alike for PATH-1; only listed
 * documents are read (D53).
 * Author: Rhythm113
 */
$doc = $_GET['doc'] ?? 'intro';
if (!in_array($doc, ['intro', 'setup'], true)) {
    http_response_code(404);
    exit;
}
header('Content-Type: text/plain');
readfile(__DIR__ . '/../../files/' . $doc . '.txt');
