<?php
/*
 * Orange fixture php-codeigniter3/campus - look-alike: only the commented-out hook names it,
 * so it is open
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Payroll extends CI_Controller
{
    public function index()
    {
        $this->load->view('finance');
    }
}
