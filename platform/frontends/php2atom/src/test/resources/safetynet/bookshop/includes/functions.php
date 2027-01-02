<?php

/** Every page prints through this function, so it has many callers and more than one sink. */
function bookshop_print($text, $kind = 'text')
{
    $line = bookshop_wrap($text, $kind);
    echo $line;
    print $text;
    bookshop_audit($text);
    bookshop_audit($line);
}

function bookshop_wrap($text, $kind)
{
    if ($kind === 'raw') {
        return $text;
    }
    return bookshop_tag($kind, $text);
}

function bookshop_tag($tag, $body)
{
    return "<$tag>" . $body . "</$tag>";
}

function bookshop_audit($entry)
{
    global $wpdb;
    $wpdb->query("INSERT INTO audit VALUES ('" . $entry . "')");
    $wpdb->query("UPDATE audit SET last = '" . bookshop_wrap($entry, 'raw') . "'");
}

function bookshop_even(array $parts, $found)
{
    if (!$parts) {
        return $found;
    }
    return bookshop_odd(array_slice($parts, 1), $found . $parts[0]);
}

function bookshop_odd(array $parts, $found)
{
    if (!$parts) {
        return $found;
    }
    return bookshop_even(array_slice($parts, 1), $found);
}

function bookshop_append(&$target, string $value): void
{
    $target = $target . $value;
}

function bookshop_words(string $text): iterable
{
    foreach (explode(' ', $text) as $word) {
        $kept = yield $word;
        if ($kept === false) {
            return;
        }
    }
}
