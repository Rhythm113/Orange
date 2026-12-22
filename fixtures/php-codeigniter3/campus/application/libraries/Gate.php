<?php
/*
 * Orange fixture php-codeigniter3/campus - a login library
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Gate
{
    protected $CI;

    public function __construct()
    {
        $this->CI =& get_instance();
    }

    public function is_logged_in()
    {
        return (bool) $this->CI->session->userdata('user_id');
    }

    public function require_login()
    {
        if (!$this->is_logged_in()) {
            redirect('login');
        }
    }
}
