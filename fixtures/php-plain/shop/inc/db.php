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

function delete_user($db, $userId)
{
    mysqli_query($db, 'DELETE FROM users WHERE id = ' . (int) $userId);
}

function update_setting($db, $userId, $theme)
{
    $stmt = mysqli_prepare($db, 'UPDATE users SET theme = ? WHERE id = ?');
    mysqli_stmt_bind_param($stmt, 'si', $theme, $userId);
    mysqli_stmt_execute($stmt);
}

function set_password($db, $userId, $password)
{
    $stmt = mysqli_prepare($db, 'UPDATE users SET hash = ? WHERE id = ?');
    $hash = password_hash($password, PASSWORD_DEFAULT);
    mysqli_stmt_bind_param($stmt, 'si', $hash, $userId);
    mysqli_stmt_execute($stmt);
}

function set_email($db, $userId, $email)
{
    $sql = 'UPDATE users SET email = ? WHERE id = ?';
    $stmt = mysqli_prepare($db, $sql);
    mysqli_stmt_bind_param($stmt, 'si', $email, $userId);
    mysqli_stmt_execute($stmt);
}

function find_product($db, $id)
{
    $id = mysqli_real_escape_string($db, $id);
    $res = mysqli_query($db, "SELECT id, name FROM products WHERE id = " . $id);
    return mysqli_fetch_assoc($res);
}

function find_by_sku($db, $sku)
{
    $res = mysqli_query($db, "SELECT id, name FROM products WHERE sku = '" . mysqli_real_escape_string($db, $sku) . "'");
    return mysqli_fetch_assoc($res);
}

function get_order($db, $id)
{
    $res = mysqli_query($db, 'SELECT * FROM orders WHERE id = ' . $id);
    return mysqli_fetch_assoc($res);
}

function get_order_for_user($db, $id, $userId)
{
    $stmt = mysqli_prepare($db, 'SELECT * FROM orders WHERE id = ? AND user_id = ?');
    mysqli_stmt_bind_param($stmt, 'ii', $id, $userId);
    mysqli_stmt_execute($stmt);
    return mysqli_fetch_assoc(mysqli_stmt_get_result($stmt));
}
