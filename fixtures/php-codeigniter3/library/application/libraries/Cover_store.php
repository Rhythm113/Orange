<?php
/*
 * Orange fixture php-codeigniter3/library - reads scanned covers
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Cover_store
{
    private $folder = '/srv/library/scans/';

    public function read($file)
    {
        $path = $this->folder . $file;
        return is_file($path) ? file_get_contents($path) : '';
    }
}
