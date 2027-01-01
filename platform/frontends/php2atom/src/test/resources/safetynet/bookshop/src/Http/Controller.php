<?php

namespace Bookshop\Http;

use Bookshop\Model\{Book, EntityFactory, Format};
use Bookshop\Storage\BookRepository as Books;

class Controller
{
    private CoverClient $covers;

    public function __construct(private Books $books, protected ?string $theme = null)
    {
        $this->covers = new CoverClient();
    }

    public function show($id)
    {
        foreach ($this->books->rows($id, $_COOKIE['last']) as $row) {
            echo $row;
        }
        echo $this->covers->fetch($_GET['cover']);
    }

    public static function saveNote($note, $author)
    {
        global $wpdb;
        $wpdb->query("INSERT INTO notes VALUES ('$note', '" . esc_html($author) . "')");
        \bookshop_print($note, 'note');
    }

    public function decorate($title)
    {
        return $this->theme . '<b>' . $title . '</b>';
    }

    public function store(): void
    {
        $entity = EntityFactory::make($_POST['kind'], $_POST['title']);
        $this->books->save($entity, $_POST['note']);
        echo $entity->render('Saved ');

        $book = new Book($_POST['title'], 12.5, Format::fromInput($_POST['format']));
        echo $book->label(), $book->format->suffix();

        $action = 'decorate';
        echo $this->$action($_POST['title']);
        echo call_user_func([$this, 'decorate'], $_POST['subtitle']);
    }

    public function search(): array
    {
        $fields = ['title' => $_GET['title'], 'limit' => '10'];
        foreach ($fields as $name => &$field) {
            $field = trim($field);
        }
        unset($field);
        $safe = sanitize_text_field($_GET['title']);
        return $this->books->filter('title', $fields['title'])->filter('author', $safe)->all();
    }
}
