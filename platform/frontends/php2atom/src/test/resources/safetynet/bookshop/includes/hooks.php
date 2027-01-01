<?php

function bookshop_filter_title($title, $suffix)
{
    return $title . $suffix;
}

function bookshop_page_title()
{
    $title = apply_filters('bookshop_title', $_GET['title'], $_GET['suffix']);
    bookshop_print($title, 'h1');
    $subtitle = apply_filters('bookshop_unknown', $_GET['subtitle']);
    bookshop_print($subtitle, 'h2');
}

function bookshop_forms()
{
    bookshop_print($_POST['first']);
    bookshop_print($_POST['second'], 'raw');
    bookshop_print(bookshop_wrap($_POST['third'], 'em'), 'strong');
    bookshop_print(esc_html($_POST['escaped']));

    $path = bookshop_even(explode('/', $_SERVER['REQUEST_URI']), '');
    bookshop_print($path, 'nav');

    $message = 'Hello ';
    bookshop_append($message, $_COOKIE['name']);
    bookshop_print($message);

    foreach (bookshop_words($_GET['words']) as $word) {
        bookshop_print($word, 'li');
    }
}

function bookshop_page()
{
    include __DIR__ . '/pages/' . $_GET['page'] . '.php';
}
