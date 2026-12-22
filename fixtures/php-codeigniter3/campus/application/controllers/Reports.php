<?php
/*
 * Orange fixture php-codeigniter3/campus - BAC-1: the login check sends a header and goes on
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Reports extends CI_Controller
{
    public function __construct()
    {
        parent::__construct();
        if (!$this->session->userdata('user_id')) {
            header('Location: /login');
        }
    }

    public function index()
    {
        $this->load->view('reports');
    }
}
