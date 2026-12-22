<?php
/*
 * Orange fixture php-codeigniter3/campus - public course pages: addresses, arguments,
 * parameters and models
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Courses extends MY_Controller
{
    public function __construct()
    {
        parent::__construct();
        $this->load->model('course_model', 'courses');
    }

    public function index()
    {
        $text = $this->input->get('q', TRUE);
        $page = (int) $this->input->get('page');
        $this->load->view('courses/list', array('rows' => $this->courses->search($text), 'page' => $page));
    }

    public function view($id)
    {
        $course = $this->courses->find($id);
        if (!$course) {
            show_404();
        }
        $this->load->view('courses/view', array('course' => $course));
    }

    public function archive($term, $year = '')
    {
        $this->load->view('courses/list', array('rows' => array(), 'page' => 1));
    }

    public function rate($id)
    {
        if ($this->input->method() !== 'post') {
            show_404();
            exit;
        }
        $this->courses->rate($id, (int) $this->input->post('stars'));
        echo 'Thank you';
    }

    public function find()
    {
        echo json_encode($this->courses->search($this->input->get_post('term')));
    }
}
