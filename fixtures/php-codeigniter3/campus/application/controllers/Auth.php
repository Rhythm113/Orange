<?php
/*
 * Orange fixture php-codeigniter3/campus - sign in and out
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Auth extends CI_Controller
{
    public function login()
    {
        $this->form_validation->set_rules('email', 'Email', 'trim|required|valid_email');
        $this->form_validation->set_rules('password', 'Password', 'required');
        if ($this->form_validation->run() === FALSE) {
            $this->load->view('login', array('next' => $this->input->get('next')));
            return;
        }
        $this->load->model('user_model');
        $user = $this->user_model->check($this->input->post('email'), $this->input->post('password'));
        if (!$user) {
            redirect('login');
        }
        if ($this->input->post('remember')) {
            $this->input->set_cookie('remember', '1', 86400);
        }
        $this->session->set_userdata(array('user_id' => $user->id, 'role' => $user->role));
        redirect('profile');
    }

    public function logout()
    {
        $this->session->sess_destroy();
        redirect('login');
    }
}
