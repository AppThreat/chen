<?php

namespace Bookshop\Support;

interface Renderable
{
    const FORMAT = 'html';

    public function render(string $prefix): string;
}
