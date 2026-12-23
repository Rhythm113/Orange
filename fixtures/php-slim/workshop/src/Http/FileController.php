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
}
