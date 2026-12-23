<?php
/*
 * Orange fixture php-codeigniter3/library - members in the database
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Member_model extends CI_Model
{
    public function check($card, $pin)
    {
        $member = $this->db->get_where('members', array('card' => $card))->row();
        return ($member && password_verify($pin, $member->pin)) ? $member : NULL;
    }

    public function all($filter)
    {
        if ($filter) {
            $this->db->like('name', $filter);
        }
        return $this->db->get('members')->result();
    }

    public function remove($id)
    {
        $this->db->where('id', $id)->delete('members');
    }

    public function clear_fines($id)
    {
        $this->db->where('id', $id)->update('members', array('fines' => 0));
    }
}
