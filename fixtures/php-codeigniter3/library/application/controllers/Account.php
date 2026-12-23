<?php
/*
 * Orange fixture php-codeigniter3/library - login and logout
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Account extends CI_Controller
{
    public function login()
    {
        $card = $this->input->post('card');
        if ($card) {
            $this->load->model('member_model');
            $member = $this->member_model->check($card, $this->input->post('pin'));
            if ($member) {
                $this->session->set_userdata(array('member_id' => $member->id, 'role' => $member->role));
                redirect('loans');
            }
        }
        $this->load->view('login', array('card' => $card));
    }

    public function logout()
    {
        $this->session->sess_destroy();
        redirect('login');
    }
}
