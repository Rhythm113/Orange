<?php
/*
 * Orange fixture php-codeigniter3/library - the start page
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Welcome extends CI_Controller
{
    public function index()
    {
        $this->load->view('welcome', array('open' => date('H') > 8));
    }
}
