<?php
/*
 * Orange fixture php-codeigniter3/library - base classes of the pages
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Member_Controller extends CI_Controller
{
    public function __construct()
    {
        parent::__construct();
        if (!$this->session->userdata('member_id')) {
            redirect('login');
        }
    }
}

class Desk_Controller extends Member_Controller
{
    public function __construct()
    {
        parent::__construct();
        if ($this->session->userdata('role') !== 'librarian') {
            show_error('Librarians only', 403);
        }
    }
}
