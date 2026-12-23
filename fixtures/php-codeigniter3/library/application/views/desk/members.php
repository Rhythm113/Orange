<?php /* Orange fixture php-codeigniter3/library - a view. Author: Rhythm113 */ ?>
<h1>Members</h1>
<input name="filter" value="<?php echo htmlspecialchars($filter); ?>">
<?php foreach ($rows as $row): ?>
<p><?= html_escape($row->name) ?></p>
<?php endforeach; ?>
