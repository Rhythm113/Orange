<?php
/*
 * Orange fixture php-codeigniter3/library - the framework's front controller
 * Author: Rhythm113
 */
define('ENVIRONMENT', 'production');
$system_path = 'system';
$application_folder = 'application';
define('BASEPATH', $system_path . '/');
define('APPPATH', $application_folder . '/');
require_once BASEPATH . 'core/CodeIgniter.php';
