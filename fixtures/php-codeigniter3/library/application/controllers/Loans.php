<?php
/*
 * Orange fixture php-codeigniter3/library - loans of a member
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Loans extends Member_Controller
{
    public function __construct()
    {
        parent::__construct();
        $this->load->model('loan_model');
    }

    public function index()
    {
        $rows = $this->loan_model->of($this->session->userdata('member_id'));
        $this->load->view('loans/list', array('rows' => $rows));
    }

    public function show($id)
    {
        $this->load->view('loans/show', array('loan' => $this->loan_model->get($id)));
    }

    public function renew($id)
    {
        $this->db->where('id', $id);
        $this->db->update('loans', array('due' => date('Y-m-d', time() + 14 * 86400)));
        redirect('loans');
    }

    public function receipt($id)
    {
        $loan = $this->loan_model->of_member($id, $this->session->userdata('member_id'));
        $this->load->view('loans/show', array('loan' => $loan));
    }

    public function history($id)
    {
        $loan = $this->loan_model->get($id);
        if ($loan->member_id != $this->session->userdata('member_id')) {
            show_404();
        }
        $this->load->view('loans/show', array('loan' => $loan));
    }
}
