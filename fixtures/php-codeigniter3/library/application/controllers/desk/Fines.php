<?php
/*
 * Orange fixture php-codeigniter3/library - fines, for librarians
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Fines extends CI_Controller
{
    public function __construct()
    {
        parent::__construct();
        if ($this->session->userdata('role') !== 'librarian') {
            header('Location: /login');
        }
        $this->load->model('member_model');
    }

    public function clear($id)
    {
        $this->member_model->clear_fines($id);
        echo 'Cleared';
    }
}
