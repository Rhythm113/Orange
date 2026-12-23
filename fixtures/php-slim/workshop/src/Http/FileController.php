<?php
/*
 * Orange fixture php-slim/workshop - files for everybody
 * Author: Rhythm113
 */

namespace Workshop\Http;

use Psr\Http\Message\ResponseInterface as Response;
use Psr\Http\Message\ServerRequestInterface as Request;

final class FileController
{
    public function download(Request $request, Response $response, array $args): Response
    {
        $path = __DIR__ . '/../../var/files/' . basename($args['name']);
        if (!is_file($path)) {
            return $response->withStatus(404);
        }
        $response->getBody()->write((string) file_get_contents($path));
        return $response->withHeader('Content-Type', 'application/octet-stream');
    }

    public function manual(Request $request, Response $response): Response
    {
        $part = $request->getQueryParams()['part'] ?? 'index';
        $text = file_get_contents(__DIR__ . '/../../var/manuals/' . $part . '.txt');
        $response->getBody()->write((string) $text);
        return $response->withHeader('Content-Type', 'text/plain');
    }

    public function drawing(Request $request, Response $response): Response
    {
        $number = (int) ($request->getQueryParams()['number'] ?? 0);
        $response->getBody()->write((string) file_get_contents(__DIR__ . '/../../var/drawings/' . $number . '.svg'));
        return $response->withHeader('Content-Type', 'image/svg+xml');
    }
}
