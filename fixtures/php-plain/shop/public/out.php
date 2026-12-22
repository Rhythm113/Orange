<?php
/*
 * Orange fixture php-plain/shop: REDIR-1. Redirects to any URL it is given.
 * Author: Rhythm113
 */
header('Location: ' . $_GET['url']);
exit;
