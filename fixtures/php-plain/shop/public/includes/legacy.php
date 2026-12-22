<?php
/*
 * Orange fixture php-plain/shop: decoy. A direct-access guard at the top,
 * so it is not an endpoint (D22).
 * Author: Rhythm113
 */
if (!defined('SHOP')) {
    exit('No direct access');
}

function legacy_banner()
{
    return $_GET['banner'];
}

echo legacy_banner();
