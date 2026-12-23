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

    public function hello(Request $request, Response $response): Response
    {
        $name = $request->getQueryParams()['name'] ?? 'you';
        $response->getBody()->write('<h1>Hello ' . $name . '</h1>');
        return $response;
    }

    public function greet(Request $request, Response $response): Response
    {
        $name = $request->getQueryParams()['name'] ?? 'you';
        $response->getBody()->write('<h1>Hello ' . htmlspecialchars($name) . '</h1>');
        return $response;
    }

    public function leave(Request $request, Response $response): Response
    {
        $to = $request->getQueryParams()['to'] ?? '/';
        return $response->withHeader('Location', $to)->withStatus(302);
    }

    public function language(Request $request, Response $response): Response
    {
        $lang = $request->getQueryParams()['lang'] ?? 'en';
        return $response->withHeader('Location', '/?lang=' . urlencode($lang))->withStatus(302);
    }
}
