<?php
/**
 * Plugin Name: Bookshop
 */
use Bookshop\Http\Controller;
use Bookshop\Storage\BookRepository;

require_once __DIR__ . '/includes/functions.php';
require_once __DIR__ . '/includes/hooks.php';

$bookshop_controller = new Controller(new BookRepository($wpdb));

add_action('init', 'bookshop_init');
add_action('bookshop_show', [$bookshop_controller, 'show']);
add_action('bookshop_save', array('Bookshop\Http\Controller', 'saveNote'), 10, 2);
add_action('bookshop_notice', function ($message, $level = 'info') use ($bookshop_controller) {
    echo "<p class='$level'>" . $message . "</p>";
});

add_filter('bookshop_title', 'bookshop_filter_title', 10, 2);
add_filter('bookshop_title', [$bookshop_controller, 'decorate']);
add_filter('bookshop_price', fn($price) => $price * 1.2);

function bookshop_init(): void
{
    do_action('bookshop_show', $_GET['id']);
    do_action('bookshop_save', $_POST['note'], $_POST['author']);
    do_action('bookshop_notice', $_REQUEST['notice']);
}
