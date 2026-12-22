<?php
/*
 * Orange fixture php-codeigniter3/campus - user accounts
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class User_model extends CI_Model
{
    public function check($email, $password)
    {
        $user = $this->db->get_where('users', array('email' => $email))->row();
        return ($user && password_verify($password, $user->password)) ? $user : NULL;
    }

    public function update_profile($id, $row)
    {
        $this->db->where('id', $id)->update('users', $row);
    }

    public function delete($id)
    {
        $this->db->delete('users', array('id' => $id));
    }
}
