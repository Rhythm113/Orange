<?php
/*
 * Orange fixture php-plain/shop: $_REQUEST is a query parameter on GET
 * and a form field on POST (D25).
 * Author: Rhythm113
 */
header('Content-Type: application/json');
echo json_encode(['pong' => $_REQUEST['echo'] ?? '']);
