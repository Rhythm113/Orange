<?php
/*
 * Orange fixture php-plain/shop: database helpers, outside the web root.
 * Author: Rhythm113
 */
require_once __DIR__ . '/config.php';

function get_invoice($db, $id)
{
    $sql = "SELECT * FROM invoices WHERE id = " . $id;
    $res = mysqli_query($db, $sql);
    return mysqli_fetch_assoc($res);
}

function search_products($db, $q)
{
    $stmt = mysqli_prepare($db, 'SELECT id, name FROM products WHERE name LIKE ?');
    $like = '%' . $q . '%';
    mysqli_stmt_bind_param($stmt, 's', $like);
    mysqli_stmt_execute($stmt);
    return mysqli_fetch_all(mysqli_stmt_get_result($stmt), MYSQLI_ASSOC);
}

function list_orders($db, $status)
{
    $res = mysqli_query($db, "SELECT * FROM orders WHERE status = '" . $status . "'");
    return mysqli_fetch_all($res, MYSQLI_ASSOC);
}

function create_order($db, $productId, $qty, $note)
{
    $stmt = mysqli_prepare($db, 'INSERT INTO orders (product_id, qty, note) VALUES (?, ?, ?)');
    mysqli_stmt_bind_param($stmt, 'iis', $productId, $qty, $note);
    return mysqli_stmt_execute($stmt);
}

function delete_order($db, $id)
{
    mysqli_query($db, 'DELETE FROM orders WHERE id = ' . (int) $id);
}

function list_users($db, $pageNo)
{
    $offset = ($pageNo - 1) * 20;
    return mysqli_fetch_all(mysqli_query($db, 'SELECT id, name, role FROM users LIMIT 20 OFFSET ' . $offset), MYSQLI_ASSOC);
}

function set_role($db, $userId, $role)
{
    mysqli_query($db, "UPDATE users SET role = '" . $role . "' WHERE id = " . $userId);
}
