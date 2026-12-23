<?php
/*
 * Orange fixture php-codeigniter3/library - counts links to other sites
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Link_log
{
    public function follow($target)
    {
        file_put_contents('/srv/library/links.log', date('c') . "\n", FILE_APPEND);
        header('Location: ' . $target);
        exit;
    }
}
