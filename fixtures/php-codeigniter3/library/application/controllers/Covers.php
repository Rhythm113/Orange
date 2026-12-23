<?php
/*
 * Orange fixture php-codeigniter3/library - pictures of books
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Covers extends CI_Controller
{
    public function show()
    {
        $name = $this->input->get('name');
        header('Content-Type: image/jpeg');
        readfile(FCPATH . 'covers/' . $name);
    }

    public function scan()
    {
        $this->load->library('cover_store');
        header('Content-Type: image/png');
        echo $this->cover_store->read($this->input->get('file'));
    }

    public function thumb()
    {
        $name = basename($this->input->get('name'));
        header('Content-Type: image/jpeg');
        readfile(FCPATH . 'covers/thumbs/' . $name);
    }

    public function frame()
    {
        $size = $this->input->get('size');
        if (!in_array($size, array('small', 'large'), TRUE)) {
            show_404();
        }
        header('Content-Type: image/png');
        readfile(FCPATH . 'covers/frame-' . $size . '.png');
    }
}
