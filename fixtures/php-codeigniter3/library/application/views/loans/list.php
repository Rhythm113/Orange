<?php /* Orange fixture php-codeigniter3/library - a view. Author: Rhythm113 */ ?>
<h1>Your loans</h1>
<?php foreach ($rows as $row): ?>
<p><?= html_escape($row->title) ?></p>
<?php endforeach; ?>
