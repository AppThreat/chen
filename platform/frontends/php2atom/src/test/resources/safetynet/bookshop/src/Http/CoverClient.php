<?php

namespace Bookshop\Http;

use GuzzleHttp\Client;
use GuzzleHttp\Psr7\Request;

class CoverClient
{
    private Client $client;

    public function __construct(?Client $client = null)
    {
        $this->client = $client ?? new Client(['timeout' => 2]);
    }

    public function fetch(string $url): string
    {
        $request = new Request('GET', $url);
        $response = $this->client->send($request);
        return (string) $response->getBody();
    }

    public static function warm(Client $client, string $url): void
    {
        $response = $client->get($url);
        echo $response;
    }

    public static function proxy(): void
    {
        $client = new Client(['base_uri' => $_GET['host']]);
        self::warm($client, '/status');
    }
}
