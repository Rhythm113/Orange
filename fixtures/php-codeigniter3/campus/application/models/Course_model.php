<?php
/*
 * Orange fixture php-codeigniter3/campus - courses
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Course_model extends CI_Model
{
    public function search($text)
    {
        return $this->db->like('title', $text)->get('courses')->result();
    }

    public function find($id)
    {
        return $this->db->get_where('courses', array('id' => $id))->row();
    }

    public function rate($id, $stars)
    {
        $this->db->insert('ratings', array('course_id' => $id, 'stars' => $stars));
    }
}
