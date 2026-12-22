<?php
/*
 * Orange fixture php-codeigniter3/campus - the home page. Only index() is a page: the other
 * functions are hidden, private or protected
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Welcome extends CI_Controller
{
    public function index()
    {
        $this->load->view('welcome', array('banner' => $this->_banner()));
    }

    public function _banner()
    {
        return $this->input->get('banner_hidden') ? '' : $this->text();
    }

    private function text()
    {
        return 'Welcome';
    }

    protected function reset_cache()
    {
        $this->db->truncate('cache');
    }
}
