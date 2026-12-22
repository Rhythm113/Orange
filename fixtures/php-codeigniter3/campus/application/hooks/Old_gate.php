<?php
/*
 * Orange fixture php-codeigniter3/campus - look-alike: this hook is commented out in
 * config/hooks.php, so it protects nothing
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Old_gate
{
    public function check()
    {
        $CI =& get_instance();
        if (!$CI->session->userdata('user_id')) {
            redirect('login');
        }
    }
}
