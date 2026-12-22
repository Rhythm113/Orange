<?php
/*
 * Orange fixture php-codeigniter3/campus - guarded only by the hook in config/hooks.php
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Finance extends CI_Controller
{
    public function index()
    {
        $this->load->view('finance');
    }
}
