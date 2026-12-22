<?php
/*
 * Orange fixture php-codeigniter3/campus - BAC-3: every page checks the role except delete()
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Notices extends CI_Controller
{
    public function index()
    {
        if (!is_staff()) {
            redirect('login');
        }
        $this->load->view('notices');
    }

    public function publish()
    {
        if (!is_staff()) {
            redirect('login');
        }
        $this->db->insert('notices', array('title' => $this->input->post('title')));
    }

    public function delete($id)
    {
        $this->db->delete('notices', array('id' => $id));
        redirect('notices');
    }
}
