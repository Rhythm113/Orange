<?php
/*
 * Orange fixture php-codeigniter3/campus - BAC-4: an admin page that checks only the login
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Logs extends Member_Controller
{
    public function index()
    {
        $this->load->view('admin/logs', array('day' => $this->input->get('day')));
    }
}
