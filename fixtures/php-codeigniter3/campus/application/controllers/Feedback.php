<?php
/*
 * Orange fixture php-codeigniter3/campus - look-alike of BAC-3: writes with no check, and so
 * does its neighbour, because the form is public
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Feedback extends CI_Controller
{
    public function index()
    {
        $this->load->view('feedback');
    }

    public function send()
    {
        $agent = $this->input->get_request_header('X-Client');
        $this->db->insert('feedback', array(
            'text'   => $this->input->post('text'),
            'client' => $agent,
            'lang'   => $this->input->cookie('lang'),
        ));
        echo 'Thank you';
    }

    public function show()
    {
        echo 'Ticket ' . (int) $this->uri->segment(3);
    }
}
