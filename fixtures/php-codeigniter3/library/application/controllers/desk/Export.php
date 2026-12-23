<?php
/*
 * Orange fixture php-codeigniter3/library - lists for the accountant
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Export extends CI_Controller
{
    public function members()
    {
        $this->load->model('member_model');
        header('Content-Type: text/csv');
        foreach ($this->member_model->all('') as $row) {
            echo $row->name . ';' . $row->card . ';' . $row->fines . "\n";
        }
    }
}
