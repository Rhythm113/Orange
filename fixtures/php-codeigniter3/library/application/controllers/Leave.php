<?php
/*
 * Orange fixture php-codeigniter3/library - links to other sites
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Leave extends CI_Controller
{
    public function index()
    {
        $url = $this->input->get('url');
        redirect($url);
    }

    public function partner()
    {
        $this->load->library('link_log');
        $this->link_log->follow($this->input->get('site'));
    }

    public function book()
    {
        redirect('book/' . $this->input->get('id'));
    }

    public function back()
    {
        $to = $this->input->get('to');
        if (!in_array($to, array('books', 'loans'), TRUE)) {
            $to = 'books';
        }
        redirect($to);
    }
}
