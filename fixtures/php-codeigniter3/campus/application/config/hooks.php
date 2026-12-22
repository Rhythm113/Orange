<?php
/*
 * Orange fixture php-codeigniter3/campus - one hook in force, one commented out
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

$hook['post_controller_constructor'] = array(
    'class'    => 'Portal_gate',
    'function' => 'check',
    'filename' => 'Portal_gate.php',
    'filepath' => 'hooks',
);
/*
$hook['pre_controller'] = array(
    'class'    => 'Old_gate',
    'function' => 'check',
    'filename' => 'Old_gate.php',
    'filepath' => 'hooks',
);
*/
