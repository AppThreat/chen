<?php

namespace Bookshop\Storage;

use Bookshop\Model\Entity;

class BookRepository
{
    private string $table = 'books';
    private ?string $where = null;

    public function __construct(private \wpdb $db)
    {
    }

    public function filter(string $column, mixed $value): self
    {
        $this->where = $column . " = '" . $value . "'";
        return $this;
    }

    public function find($id)
    {
        global $wpdb;
        return $wpdb->get_results("SELECT * FROM books WHERE id = " . $id);
    }

    public function all(): array
    {
        return $this->db->get_results("SELECT * FROM {$this->table} WHERE {$this->where}");
    }

    public function save(Entity $entity, string $note): bool
    {
        $label = $entity->label();
        $sql = <<<SQL
        INSERT INTO {$this->table} (label, note)
        VALUES ('$label', '$note')
        SQL;
        return (bool) $this->db->query($sql);
    }

    public function rows(string ...$ids): \Generator
    {
        foreach ($ids as $position => $id) {
            yield $position => $this->find($id);
        }
        yield from $this->all();
    }
}
