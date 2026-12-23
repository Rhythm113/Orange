<?php /* Orange fixture php-codeigniter3/library - a view. Author: Rhythm113 */ ?>
<h1><?= $title ?></h1>
<p>You searched for <?= $q ?></p>
<ul>
<?php foreach ($rows as $row): ?>
<li><?= html_escape($row->title) ?></li>
<?php endforeach; ?>
</ul>
