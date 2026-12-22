<?php
/*
 * Orange fixture php-codeigniter3/campus - pages for logged-in users, guarded by the base
 * controller. redirect() ends the request (look-alike of BAC-1)
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Profile extends Member_Controller
{
    public function index()
    {
        $this->load->view('profile');
    }

    public function update()
    {
        $this->load->model('user_model');
        $post = $this->input->post();
        $this->user_model->update_profile($this->session->userdata('user_id'), array(
            'name'  => $post['name'],
            'phone' => $post['phone'],
        ));
        redirect('profile');
    }

    public function photo()
    {
        $this->load->library('upload', array('upload_path' => './photos/', 'allowed_types' => 'png'));
        if (!$this->upload->do_upload('avatar')) {
            echo $this->upload->display_errors();
            return;
        }
        redirect('profile');
    }
}
