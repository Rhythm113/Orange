<?php
/*
 * Orange fixture php-codeigniter3/library - addresses
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

$route['default_controller'] = 'welcome';
$route['404_override'] = '';
$route['translate_uri_dashes'] = FALSE;

$route['login'] = 'account/login';
$route['book/(:num)'] = 'books/show/$1';
