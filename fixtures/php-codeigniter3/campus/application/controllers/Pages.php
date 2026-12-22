<?php
/*
 * Orange fixture php-codeigniter3/campus - _remap() answers every address below /pages
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Pages extends CI_Controller
{
    public function _remap($slug)
    {
        $known = array('about', 'contact');
        if (!in_array($slug, $known)) {
            show_404();
        }
        $this->load->view('page', array('slug' => $slug));
    }

    public function hidden()
    {
        echo 'never reached by address';
    }
}
