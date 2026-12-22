<?php
/*
 * Orange fixture php-plain/shop: safe look-alike of import.php; JSON
 * creates no objects.
 * Author: Rhythm113
 */
$data = json_decode($_POST['payload'], true);
header('Content-Type: application/json');
echo json_encode(['type' => gettype($data)]);
