<?php

namespace Bookshop\Model;

use Bookshop\Support\{LogsEvents, Renderable};

abstract class Entity implements Renderable
{
    use LogsEvents;

    protected int|string $id = 0;
    public ?Entity $parent = null;

    abstract public function label(): string;

    public static function create(string $title, int|float|null $price = null): static
    {
        return new static($title, $price);
    }

    public function render(string $prefix): string
    {
        $this->log('render', $prefix);
        return $prefix . $this->label();
    }
}
