<?php
/*
 * Orange fixture php-codeigniter3/library - members, for librarians
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Members extends Desk_Controller
{
    public function index()
    {
        $this->load->model('member_model');
        $filter = $this->input->get('filter');
        $this->load->view('desk/members', array('rows' => $this->member_model->all($filter), 'filter' => $filter));
    }

    public function remove($id)
    {
        $this->load->model('member_model');
        $this->member_model->remove($id);
        redirect('desk/members');
    }
}
