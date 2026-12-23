<?php
/*
 * Orange fixture php-slim/workshop - parts a visitor wants to order
 * Author: Rhythm113
 */

namespace Workshop\Http;

use Psr\Http\Message\ResponseInterface as Response;
use Psr\Http\Message\ServerRequestInterface as Request;
use Workshop\Store\Baskets;

final class BasketController
{
    public function __construct(private Baskets $baskets)
    {
    }

    public function show(Request $request, Response $response): Response
    {
        $kept = $request->getCookieParams()['basket'] ?? '';
        $items = unserialize(base64_decode($kept));
        $response->getBody()->write(count((array) $items) . ' parts');
        return $response;
    }

    public function load(Request $request, Response $response): Response
    {
        $form = $request->getParsedBody();
        $items = $this->baskets->open($form['saved'] ?? '');
        $response->getBody()->write(count($items) . ' parts');
        return $response;
    }

    public function old(Request $request, Response $response): Response
    {
        $items = json_decode($request->getCookieParams()['basket_v1'] ?? '[]', true);
        $response->getBody()->write(count((array) $items) . ' parts');
        return $response;
    }
}
