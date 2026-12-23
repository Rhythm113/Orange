<?php
/*
 * Orange fixture php-codeigniter3/library - books in the database
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Book_model extends CI_Model
{
    public function search($text)
    {
        $this->db->where("title LIKE '%" . $text . "%'");
        return $this->db->get('books')->result();
    }

    public function by_author($name)
    {
        return $this->db->query('SELECT * FROM books WHERE author = ?', array($name))->result();
    }

    public function find($id)
    {
        return $this->db->get_where('books', array('id' => $id))->row();
    }
}
