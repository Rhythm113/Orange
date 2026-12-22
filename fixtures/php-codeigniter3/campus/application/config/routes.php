<?php
/*
 * Orange fixture php-codeigniter3/campus - addresses: a named page, numbers, a regular
 * expression, a method-only address and one that is commented out
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

$route['default_controller'] = 'welcome';
$route['404_override'] = '';
$route['translate_uri_dashes'] = FALSE;

$route['login'] = 'auth/login';
$route['course/(:num)'] = 'courses/view/$1';
$route['archive/([a-z]+)/(\\d+)'] = 'courses/archive/$1/$2';
$route['grade/(:num)']['post'] = 'grades/save/$1';
// $route['signout'] = 'auth/logout';
