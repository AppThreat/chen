<?php

namespace Bookshop\Model;

class EntityFactory
{
    private const KINDS = ['book' => Book::class, 'magazine' => Magazine::class];

    public static function make(string $kind, string $title): Entity
    {
        $class = self::KINDS[$kind] ?? Book::class;
        return new $class($title);
    }

    public function build(string $kind, string $title): ?Entity
    {
        $class = '\\Bookshop\\Model\\Magazine';
        if ($kind === 'magazine') {
            return new $class($title);
        }
        $method = 'create';
        return Book::$method($title);
    }
}
