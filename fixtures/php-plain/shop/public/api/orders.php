<?php
/*
 * Orange fixture php-plain/shop: a switch on REQUEST_METHOD gives exactly
 * its case methods, and each case's reads belong to that method (D23,
 * D25). The POST case reads a JSON body.
 * Author: Rhythm113
 */
require_once __DIR__ . '/../../inc/db.php';
header('Content-Type: application/json');

switch ($_SERVER['REQUEST_METHOD']) {
    case 'GET':
        $status = $_GET['status'] ?? 'open';
        echo json_encode(list_orders($db, $status));
        break;
    case 'POST':
        $data = json_decode(file_get_contents('php://input'), true);
        $productId = (int) $data['product_id'];
        $qty = (int) $data['qty'];
        $note = $data['note'] ?? '';
        echo json_encode(['created' => create_order($db, $productId, $qty, $note)]);
        break;
    case 'DELETE':
        $id = (int) $_GET['id'];
        delete_order($db, $id);
        http_response_code(204);
        break;
    default:
        http_response_code(405);
}
