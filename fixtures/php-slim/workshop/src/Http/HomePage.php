<?php
/*
 * Orange fixture php-slim/workshop - a page that is a class
 * Author: Rhythm113
 */

namespace Workshop\Http;

use Psr\Http\Message\ResponseInterface as Response;
use Psr\Http\Message\ServerRequestInterface as Request;

final class HomePage
{
    public function __invoke(Request $request, Response $response): Response
    {
        $lang = $request->getCookieParams()['lang'] ?? 'en';
        $response->getBody()->write($lang === 'de' ? 'Werkstatt' : 'Workshop');
        return $response;
    }
}
