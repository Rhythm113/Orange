<?php
/*
 * Orange fixture php-codeigniter3/campus - REST pages: the function name ends in the method
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Students extends REST_Controller
{
    public function index_get($id = NULL)
    {
        $this->response(array('id' => $id, 'fields' => $this->get('fields')), 200);
    }

    public function index_post()
    {
        $this->db->insert('students', array(
            'name'  => $this->post('name'),
            'email' => $this->post('email'),
        ));
        $this->response(array('ok' => TRUE), 201);
    }

    public function marks_get($id)
    {
        $this->response(array('id' => $id), 200);
    }
}
