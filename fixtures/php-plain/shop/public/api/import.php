<?php
/*
 * Orange fixture php-plain/shop: DESER-1. The posted payload is
 * unserialized as it is.
 * Author: Rhythm113
 */
$data = unserialize($_POST['payload']);
header('Content-Type: application/json');
echo json_encode(['type' => gettype($data)]);
