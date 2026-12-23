<?php
/*
 * Orange fixture php-codeigniter3/library - labels and files, for librarians
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Printer extends Desk_Controller
{
    public function label()
    {
        $this->load->library('label_printer');
        $this->label_printer->print_text($this->input->post('text'));
        echo 'Printed';
    }

    public function status()
    {
        $printer = $this->input->get('printer');
        $lines = shell_exec('lpstat -p ' . $printer);
        $this->load->view('desk/status', array('lines' => $lines));
    }

    public function queue()
    {
        $printer = escapeshellarg($this->input->get('printer'));
        $this->load->view('desk/status', array('lines' => shell_exec('lpq -P ' . $printer)));
    }

    public function copies()
    {
        $count = (int) $this->input->post('count');
        exec('lp -n ' . $count . ' /srv/library/rules.pdf');
        echo 'Printed';
    }
}
