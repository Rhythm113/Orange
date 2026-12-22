<?php
/*
 * Orange fixture php-codeigniter3/campus - checks written as if/else, as a role chain, and as
 * an early return
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Loans extends CI_Controller
{
    public function index()
    {
        if ($this->session->userdata('user_id')) {
            $this->load->view('loans', array('sort' => $this->input->get('sort')));
        } else {
            redirect('login');
        }
    }

    public function desk()
    {
        if ($this->session->userdata('role') == 'admin') {
            $this->load->view('loans', array('all' => TRUE));
        } elseif ($this->session->userdata('role') == 'staff') {
            $this->load->view('loans', array('all' => FALSE));
        } else {
            redirect('login');
        }
    }

    public function renew($id)
    {
        if (!$this->session->userdata('user_id')) {
            echo 'Please sign in';
            return;
        }
        $this->db->where('id', $id)->update('loans', array('renewed' => 1));
        echo 'Renewed';
    }
}
