<?php
/*
 * Orange fixture php-codeigniter3/campus - base controllers: none, a login, a staff role
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class MY_Controller extends CI_Controller
{
    public function __construct()
    {
        parent::__construct();
    }
}

class Member_Controller extends MY_Controller
{
    public function __construct()
    {
        parent::__construct();
        if (!$this->session->userdata('user_id')) {
            redirect('login');
        }
    }

    public function whoami()
    {
        $this->load->view('whoami', array('id' => $this->session->userdata('user_id')));
    }
}

class Staff_Controller extends Member_Controller
{
    public function __construct()
    {
        parent::__construct();
        $role = $this->session->userdata('role');
        if ($role !== 'staff' && $role !== 'admin') {
            show_error('Staff only', 403);
        }
    }
}
