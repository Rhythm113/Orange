<?php
/*
 * Orange fixture php-smoke: a file that parses cleanly.
 * Author: Rhythm113
 */
$name = isset($_GET['name']) ? $_GET['name'] : 'world';
?>
<h1>Hello <?php echo htmlspecialchars($name); ?></h1>
