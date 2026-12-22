<?php
/*
 * Orange fixture php-codeigniter3/campus - guarded by a library call in the constructor
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Grades extends CI_Controller
{
    public function __construct()
    {
        parent::__construct();
        $this->load->library('gate');
        $this->gate->require_login();
        $this->load->model('grade_model');
    }

    public function index()
    {
        $this->load->view('grades', array('term' => $this->input->get('term')));
    }

    public function save($id)
    {
        $this->grade_model->save_from_form($id);
        redirect('grades');
    }

    public function remove($id)
    {
        $this->grade_model->remove($id);
        redirect('grades');
    }
}
