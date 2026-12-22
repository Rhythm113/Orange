<?php
/*
 * Orange fixture php-codeigniter3/campus - grades
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Grade_model extends CI_Model
{
    public function save_from_form($id)
    {
        $row = array(
            'mark'    => $this->input->post('mark'),
            'comment' => $this->input->post('comment'),
        );
        $this->db->where('id', $id)->update('grades', $row);
    }

    public function remove($id)
    {
        $this->db->delete('grades', array('id' => $id));
    }
}
