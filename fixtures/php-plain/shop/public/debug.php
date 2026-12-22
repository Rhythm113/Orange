<?php
/*
 * Orange fixture php-plain/shop: XSS-1 with a source whose name is unknown
 * (D50): every posted field is echoed as it is.
 * Author: Rhythm113
 */
foreach ($_POST as $key => $value) {
    echo $key . ' = ' . $value . '<br>';
}
