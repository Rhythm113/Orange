<?php
/*
 * Orange fixture php-codeigniter3/library - the catalogue
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Books extends CI_Controller
{
    public function __construct()
    {
        parent::__construct();
        $this->load->model('book_model', 'books');
    }

    public function index()
    {
        $data['title'] = 'Catalogue';
        $data['q'] = $this->input->get('q');
        $data['rows'] = $this->books->search($data['q']);
        $this->load->view('books/list', $data);
    }

    public function show($id)
    {
        $book = $this->books->find($id);
        $this->load->view('books/show', array('book' => $book, 'from' => $this->input->get('from')));
    }

    public function topic()
    {
        $topic = $this->input->get('name');
        $rows = $this->db->query("SELECT * FROM books WHERE topic = '" . $topic . "'")->result();
        $this->load->view('books/list', array('title' => 'Topic', 'q' => '', 'rows' => $rows));
    }

    public function author()
    {
        $rows = $this->books->by_author($this->input->get('name'));
        $this->load->view('books/list', array('title' => 'Author', 'q' => '', 'rows' => $rows));
    }

    public function year($year)
    {
        $rows = $this->db->query('SELECT * FROM books WHERE year = ' . (int) $year)->result();
        $this->load->view('books/list', array('title' => 'Year', 'q' => '', 'rows' => $rows));
    }

    public function shelf()
    {
        $shelf = $this->db->escape($this->input->get('code'));
        $rows = $this->db->query('SELECT * FROM books WHERE shelf = ' . $shelf)->result();
        $this->load->view('books/list', array('title' => 'Shelf', 'q' => '', 'rows' => $rows));
    }

    public function wish()
    {
        $title = $this->input->post('title');
        $this->db->insert('wishes', array('title' => $title));
        echo '<p>We will look for ' . $title . '</p>';
    }

    public function suggest()
    {
        $this->output->set_content_type('application/json');
        $this->output->set_output(json_encode(array('text' => $this->input->get('text'))));
    }
}
