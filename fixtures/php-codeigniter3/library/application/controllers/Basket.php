<?php
/*
 * Orange fixture php-codeigniter3/library - books a visitor remembered
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Basket extends CI_Controller
{
    public function index()
    {
        $kept = $this->input->cookie('basket');
        $items = unserialize(base64_decode($kept));
        $this->load->view('basket', array('count' => count((array) $items)));
    }

    public function import()
    {
        $this->load->library('basket_file');
        $items = $this->basket_file->open($this->input->post('data'));
        $this->load->view('basket', array('count' => count($items)));
    }

    public function restore()
    {
        $items = json_decode($this->input->post('data'), TRUE);
        $this->load->view('basket', array('count' => count((array) $items)));
    }

    public function old()
    {
        $items = unserialize($this->input->cookie('basket_v1'), array('allowed_classes' => FALSE));
        $this->load->view('basket', array('count' => count((array) $items)));
    }
}
