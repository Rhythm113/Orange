<?php
/*
 * Orange fixture php-codeigniter3/campus - BAC-2: refund() changes data before the check;
 * pay() checks first
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Billing extends CI_Controller
{
    public function refund($id)
    {
        $this->db->where('id', $id)->update('bills', array('status' => 'refunded'));
        if ($this->session->userdata('role') !== 'admin') {
            show_error('Admins only', 403);
        }
        echo 'Refunded';
    }

    public function pay($id)
    {
        if (!$this->session->userdata('user_id')) {
            redirect('login');
        }
        $this->db->where('id', $id)->update('bills', array('status' => 'paid'));
        echo 'Paid';
    }
}
