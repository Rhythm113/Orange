<?php
/*
 * Orange fixture php-codeigniter3/library - loans in the database
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Loan_model extends CI_Model
{
    public function of($member)
    {
        return $this->db->get_where('loans', array('member_id' => $member))->result();
    }

    public function get($id)
    {
        return $this->db->get_where('loans', array('id' => $id))->row();
    }

    public function of_member($id, $member)
    {
        $this->db->where('id', $id);
        $this->db->where('member_id', $member);
        return $this->db->get('loans')->row();
    }
}
