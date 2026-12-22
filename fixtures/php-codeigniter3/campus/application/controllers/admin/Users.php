<?php
/*
 * Orange fixture php-codeigniter3/campus - staff pages; delete() needs the admin role
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Users extends Staff_Controller
{
    public function index()
    {
        $this->load->view('admin/users', array('filter' => $this->input->get('filter')));
    }

    public function delete($id)
    {
        must_be_admin();
        $this->load->model('user_model');
        $this->user_model->delete($id);
        redirect('admin/users');
    }
}
