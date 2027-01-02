<?php

namespace Bookshop\Support;

trait LogsEvents
{
    protected array $events = [];
    private static int $written = 0;

    protected function log(string $event, ?string $detail = null): static
    {
        $this->events[] = $event . ':' . $detail;
        self::$written++;
        return $this;
    }

    public function lastEvent(): ?string
    {
        return end($this->events) ?: null;
    }
}
