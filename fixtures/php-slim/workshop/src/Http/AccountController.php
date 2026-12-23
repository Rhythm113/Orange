<?php
/*
 * Orange fixture php-slim/workshop - login and logout
 * Author: Rhythm113
 */

namespace Workshop\Http;

use Psr\Http\Message\ResponseInterface as Response;
use Psr\Http\Message\ServerRequestInterface as Request;
use Workshop\Store\Accounts;

final class AccountController
{
    public function __construct(private Accounts $accounts)
    {
    }

    public function login(Request $request, Response $response): Response
    {
        if ($request->getMethod() === 'POST') {
            $form = (array) $request->getParsedBody();
            $account = $this->accounts->check((string) $form['email'], (string) $form['password']);
            if ($account !== null) {
                $_SESSION['account'] = $account['id'];
                $_SESSION['role'] = $account['role'];
                return $response->withHeader('Location', '/orders')->withStatus(302);
            }
        }
        $response->getBody()->write((string) file_get_contents(__DIR__ . '/../../templates/login.html'));
        return $response;
    }

    public function logout(Request $request, Response $response): Response
    {
        session_destroy();
        return $response->withHeader('Location', '/')->withStatus(302);
    }
}
