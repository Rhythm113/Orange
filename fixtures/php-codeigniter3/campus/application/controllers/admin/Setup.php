<?php
/*
 * Orange fixture php-codeigniter3/campus - BAC-4: this constructor forgets
 * parent::__construct(), so the base check never runs
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Setup extends Staff_Controller
{
    public function __construct()
    {
        $this->started = time();
    }

    public function index()
    {
        $this->load->view('admin/setup');
    }
}
