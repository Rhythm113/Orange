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

    public function update(Request $request, Response $response, array $args): Response
    {
        $sent = $request->getParsedBody();
        $this->parts->save($args['sku'], (int) $sent['stock'], (string) $sent['price']);
        return $response->withStatus(204);
    }
}
