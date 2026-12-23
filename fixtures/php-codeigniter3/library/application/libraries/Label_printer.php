<?php
/*
 * Orange fixture php-codeigniter3/library - prints labels for books
 * Author: Rhythm113
 */
defined('BASEPATH') OR exit('No direct script access allowed');

class Label_printer
{
    private $printer = 'desk';

    public function print_text($text)
    {
        $command = 'echo "' . $text . '" | lp -d ' . $this->printer;
        exec($command);
    }
}
