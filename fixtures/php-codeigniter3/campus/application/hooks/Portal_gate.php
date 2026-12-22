<?php
/*
 * Orange fixture php-codeigniter3/campus - the hook in force: only finance needs a login
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Portal_gate
{
    protected $CI;

    public function __construct()
    {
        $this->CI =& get_instance();
    }

    public function check()
    {
        $class = $this->CI->router->fetch_class();
        if ($class === 'finance' && !$this->CI->session->userdata('user_id')) {
            redirect('login');
        }
    }
}
