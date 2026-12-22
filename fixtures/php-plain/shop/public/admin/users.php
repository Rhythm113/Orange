<?php
/*
 * Orange fixture php-plain/shop: reads inside a POST branch belong to
 * POST only; an isset with a cast gives an optional integer (D25).
 * Author: Rhythm113
 */
require_once __DIR__ . '/../../inc/functions.php';
require_once __DIR__ . '/../../inc/auth.php';
require_once __DIR__ . '/../../inc/db.php';
require_admin();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $userId = (int) $_POST['user_id'];
    $role = $_POST['role'];
    set_role($db, $userId, $role);
}

$pageNo = isset($_GET['p']) ? (int) $_GET['p'] : 1;
$users = list_users($db, $pageNo);
?>
<table>
<?php foreach ($users as $u) { ?>
  <tr><td><?= h($u['name']) ?></td><td><?= h($u['role']) ?></td></tr>
<?php } ?>
</table>
