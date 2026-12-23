<?php
/*
 * Orange fixture php-slim/workshop - pages for the managers
 * Author: Rhythm113
 */

namespace Workshop\Http;

use Psr\Http\Message\ResponseInterface as Response;
use Psr\Http\Message\ServerRequestInterface as Request;
use Workshop\Store\Accounts;

final class StaffController
{
    public function __construct(private Accounts $accounts)
    {
    }

    public function wages(Request $request, Response $response, array $args): Response
    {
        $response->getBody()->write((string) json_encode($this->accounts->wages((int) $args['year'])));
        return $response;
    }

    public function people(Request $request, Response $response): Response
    {
        $name = $request->getQueryParams()['name'] ?? '';
        $response->getBody()->write((string) json_encode($this->accounts->find($name)));
        return $response;
    }

    public function change(Request $request, Response $response, array $args): Response
    {
        $form = $request->getParsedBody();
        $this->accounts->setRole((int) $args['person'], (string) $form['role']);
        return $response->withStatus(204);
    }

    public function debug(Request $request, Response $response): Response
    {
        $response->getBody()->write((string) json_encode($_SESSION));
        return $response;
    }
}
