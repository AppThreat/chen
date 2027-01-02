<?php

use Bookshop\Model\Magazine;

/** @var Bookshop\Http\Controller $controller */
$rows = $controller->search();
$names = array_map(function (array $row) use ($prefix): string {
    return $prefix . $row['title'];
}, $rows);
['first' => $first, 'second' => $second] = $_POST;
$copy = &$first;
$issue = Magazine::create($copy);
?>
<h1><?= $issue->label() ?></h1>
<?php foreach ($names as $index => $name): ?>
    <li><?= $index . $name ?></li>
<?php endforeach; ?>
<?php switch ($second) {
    case 'short':
        echo $second;
        break;
    default:
        echo htmlspecialchars($second);
}
