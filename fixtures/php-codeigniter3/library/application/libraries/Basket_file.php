<?php
/*
 * Orange fixture php-codeigniter3/library - baskets saved by a visitor
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Basket_file
{
    public function open($text)
    {
        $list = unserialize($text);
        return is_array($list) ? $list : array();
    }
}
