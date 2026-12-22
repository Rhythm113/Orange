<?php
/*
 * Orange fixture php-codeigniter3/campus - login and role helpers
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

function is_staff()
{
    $CI =& get_instance();
    if ($CI->session->userdata('role') === 'staff') {
        return TRUE;
    }
    return FALSE;
}

function must_be_admin()
{
    $CI =& get_instance();
    if ($CI->session->userdata('role') != 'admin') {
        show_error('Admins only', 403);
    }
}
