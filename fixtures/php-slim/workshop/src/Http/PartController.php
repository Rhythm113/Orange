<?php
/*
 * Orange fixture php-slim/workshop - parts, for other programs
 * Author: Rhythm113
 */

namespace Workshop\Http;

use Psr\Http\Message\ResponseInterface as Response;
use Psr\Http\Message\ServerRequestInterface as Request;
use Workshop\Store\Parts;

final class PartController
{
    public function __construct(private Parts $parts)
    {
    }

    public function list(Request $request, Response $response): Response
    {
        $maker = $request->getQueryParams()['maker'] ?? '';
        $response->getBody()->write((string) json_encode($this->parts->by($maker)));
        return $response;
    }

    public function search(Request $request, Response $response): Response
    {
        $text = $request->getQueryParams()['text'] ?? '';
        $response->getBody()->write((string) json_encode($this->parts->like($text)));
        return $response->withHeader('Content-Type', 'application/json');
    }

    public function makers(Request $request, Response $response): Response
    {
        $sort = $request->getQueryParams()['sort'] ?? 'name';
        $response->getBody()->write((string) json_encode($this->parts->makers($sort)));
        return $response->withHeader('Content-Type', 'application/json');
    }

    public function stock(Request $request, Response $response): Response
    {
        $sort = $request->getQueryParams()['sort'] ?? 'sku';
        if (!in_array($sort, ['sku', 'stock'], true)) {
            $sort = 'sku';
        }
        $response->getBody()->write((string) json_encode($this->parts->makers($sort)));
        return $response->withHeader('Content-Type', 'application/json');
    }

    public function update(Request $request, Response $response, array $args): Response
    {
        $sent = $request->getParsedBody();
        $this->parts->save($args['sku'], (int) $sent['stock'], (string) $sent['price']);
        return $response->withStatus(204);
    }
}
