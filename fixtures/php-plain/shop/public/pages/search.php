<?php
/*
 * Orange fixture php-plain/shop: a page behind the front controller,
 * included with a relative path that resolves against the entry file's
 * folder (D24).
 * Author: Rhythm113
 */
$q = isset($_GET['q']) ? $_GET['q'] : '';
$rows = search_products($db, $q);
?>
<h2>Results for <?= $q ?></h2>
<ul>
<?php foreach ($rows as $row) { ?>
  <li><?= h($row['name']) ?></li>
<?php } ?>
</ul>
