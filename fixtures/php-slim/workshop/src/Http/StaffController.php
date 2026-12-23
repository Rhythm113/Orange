<?php
/*
 * Orange fixture php-slim/workshop - pages for the managers
 * Author: Rhythm113
 */

namespace Workshop\Http;

use Psr\Http\Message\ResponseInterface as Response;
use Psr\Http\Message\ServerRequestInterface as Request;
use Workshop\Store\Accounts;
use Workshop\Store\Printer;

final class StaffController
{
    public function __construct(private Accounts $accounts, private Printer $printer)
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

    public function label(Request $request, Response $response): Response
    {
        $form = $request->getParsedBody();
        $this->printer->label((string) $form['text']);
        return $response->withStatus(204);
    }

    public function ticket(Request $request, Response $response): Response
    {
        $form = $request->getParsedBody();
        $this->printer->ticket((string) $form['text']);
        return $response->withStatus(204);
    }

    public function disk(Request $request, Response $response): Response
    {
        $folder = $request->getQueryParams()['folder'] ?? 'photos';
        $lines = shell_exec('du -sh /srv/workshop/' . $folder);
        $response->getBody()->write((string) $lines);
        return $response->withHeader('Content-Type', 'text/plain');
    }

    public function debug(Request $request, Response $response): Response
    {
        $response->getBody()->write((string) json_encode($_SESSION));
        return $response;
    }
}
