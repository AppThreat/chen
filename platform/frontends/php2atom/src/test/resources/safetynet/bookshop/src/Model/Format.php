<?php

namespace Bookshop\Model;

enum Format: string
{
    case Paper = 'paper';
    case Audio = 'audio';

    const Fallback = self::Paper;

    public static function fromInput(string $name): self
    {
        return self::tryFrom($name) ?? self::Fallback;
    }

    public function suffix(): string
    {
        return match ($this) {
            self::Paper => 'print',
            self::Audio => 'mp3',
        };
    }
}
