<?php
/*
 * Orange fixture php-plain/shop: included by the header, but it reads a
 * request parameter itself, so it is an endpoint of its own (D22).
 * Author: Rhythm113
 */
$active = $_GET['page'] ?? 'home';
?>
<nav>
  <a href="/index.php?page=home"<?= $active === 'home' ? ' class="on"' : '' ?>>Home</a>
  <a href="/index.php?page=search"<?= $active === 'search' ? ' class="on"' : '' ?>>Search</a>
</nav>
