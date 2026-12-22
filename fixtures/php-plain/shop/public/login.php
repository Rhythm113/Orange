<?php
/*
 * Orange fixture php-plain/shop: a positive method check, so GET and POST
 * (D23). check_login() is defined in a file this page does not include and
 * is found as the only function of that name (D24).
 * Author: Rhythm113
 */
require_once __DIR__ . '/../inc/functions.php';
require_once __DIR__ . '/../inc/db.php';
require_once __DIR__ . '/../inc/auth.php';

$next = $_GET['next'] ?? '/index.php';
$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $user = $_POST['user'];
    $pass = $_POST['password'];
    $row = check_login($user, $pass);
    if ($row) {
        $_SESSION['uid'] = $row['id'];
        $_SESSION['role'] = $row['role'];
        header('Location: ' . $next);
        exit;
    }
    $error = 'Wrong user name or password';
}

include __DIR__ . '/partials/header.php';
?>
<form method="post">
  <p><?= h($error) ?></p>
  <input name="user">
  <input name="password" type="password">
  <button>Log in</button>
</form>
<?php include __DIR__ . '/partials/footer.php'; ?>
