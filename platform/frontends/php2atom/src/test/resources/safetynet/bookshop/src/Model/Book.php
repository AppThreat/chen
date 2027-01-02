<?php

namespace Bookshop\Model;

class Book extends Entity
{
    public function __construct(
        protected string $title,
        private readonly int|float|null $price = null,
        public Format $format = Format::Paper,
    ) {
        $this->id = strtolower($title);
    }

    public function label(): string
    {
        return $this->title;
    }

    public function price(): int|float|null
    {
        return $this->price;
    }
}

final class Magazine extends Book
{
    public function label(): string
    {
        return parent::label() . ' (' . $this->format->suffix() . ')';
    }
}
