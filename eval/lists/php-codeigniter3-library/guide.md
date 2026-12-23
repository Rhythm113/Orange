# How this project works

Orange wrote this file with the help of a model. A model makes mistakes, so please read it.
Correct a line, save, and run Orange again: your file is used and never written over.
Delete the file to let the model start again.

Lines that start with "-" are read by Orange. Write "none" when there is nothing.

## Settings

- framework: CodeIgniter 2
- folders with pages: application/controllers
- folders a visitor cannot open directly: ., application/config, application/core, application/libraries, application/models, application/views
- files with a table of addresses: application/config/routes.php
- files that run before every page: application/config/autoload.php
- page for the address /: none
- address of a function without an entry in a table: /{folder}/{class}/{function}/{arguments}
- letters of folder and class in the address: all small
- ending of the class name that is not in the address: none
- beginning of the function name that is not in the address: none
- function name that is not in the address: index
- function names that start like this are no pages: none
- function that gets every address of its class: none
- function names end in the HTTP method: no
- functions and classes that check a login or a role: Member_Controller::__construct, Desk_Controller::__construct

Letters can be: all small, as in the code, first letter small, small with dashes.
An address is built from {folder}, {class}, {function} and {arguments}.

## Values of the visitor

Calls that give back something the visitor sent, and where it comes from: query, form, path, cookie, header, file, any.

- $this->input->get: query
- $this->input->post: form
- $this->input->cookie: cookie

## What calls do

Orange follows the values of the visitor to these calls. A call that is not listed does none of this.
What a call can do:

* runs its text as a database query
* picks database records by these values
* saves or deletes database records
* shows a template file
* writes this text to the page
* sends the visitor to this address and ends the request
* sends the visitor to this address and goes on
* ends the request
* opens a file with this name
* writes or deletes a file with this name
* runs this text as a command or as code
* makes text safe for HTML
* makes text safe for a database query
* gives back what the session keeps

- $this->db->delete: saves or deletes database records
- $this->db->escape: makes text safe for a database query
- $this->db->get: picks database records by these values
- $this->db->get_where: picks database records by these values
- $this->db->insert: saves or deletes database records
- $this->db->like: picks database records by these values
- $this->db->update: saves or deletes database records
- $this->db->where: picks database records by these values
- $this->load->view: shows a template file
- $this->output->set_content_type: runs this text as a command or as code
- $this->output->set_output: writes this text to the page
- $this->session->sess_destroy: ends the request
- $this->session->set_userdata: gives back what the session keeps
- $this->session->userdata: gives back what the session keeps
- html_escape: makes text safe for HTML
- redirect: sends the visitor to this address and goes on
- show_404: ends the request
- show_error: ends the request

## In words

This text is given to the model with every question about a page.

This application uses CodeIgniter 2's default routing logic where requests to undefined routes are handled by the `index.php` entry point calling `CI_Controller::router()`. If no specific route exists, it defaults to the controller named after the folder (e.g., 'books') and a method matching the URI segment (e.g., 'list'), falling back to the special `_()` method for arguments like `books/list/123` which calls `show(123)`. The framework treats `index.php` as the entry point, `__construct()` for initialization, and `_()` as a catch-all method for handling dynamic URI segments when no explicit function is defined.
