<?php
/*
 * Orange fixture php-codeigniter3/campus - look-alike: a backup copy. The class name does
 * not match the file name, so CodeIgniter answers 404
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Courses extends CI_Controller
{
    public function wipe()
    {
        $this->db->truncate('courses');
    }
}
