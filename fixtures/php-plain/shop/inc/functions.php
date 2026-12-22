<?php
/*
 * Orange fixture php-plain/shop: small helpers, outside the web root.
 * current_lang() reads a cookie from inside a function, so every page
 * that reaches it has the cookie parameter (D24). require_post() is a
 * method guard inside a function (D23).
 * Author: Rhythm113
 */

function h($s)
{
    return htmlspecialchars((string) $s, ENT_QUOTES, 'UTF-8');
}

function current_lang()
{
    return $_COOKIE['lang'] ?? 'en';
}

function require_post()
{
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
        http_response_code(405);
        exit;
    }
}

function read_doc($name)
{
    return file_get_contents(__DIR__ . '/../files/' . $name);
}
