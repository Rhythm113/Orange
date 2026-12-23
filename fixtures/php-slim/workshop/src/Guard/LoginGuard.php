<?php
/*
 * Orange fixture php-slim/workshop - middleware: a login
 * Author: Rhythm113
 */

namespace Workshop\Guard;

use Psr\Http\Message\ResponseInterface as Response;
use Psr\Http\Message\ServerRequestInterface as Request;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface as Handler;
use Slim\Psr7\Response as NewResponse;

final class LoginGuard implements MiddlewareInterface
{
    public function process(Request $request, Handler $handler): Response
    {
        if (!isset($_SESSION['account'])) {
            return (new NewResponse())->withHeader('Location', '/login')->withStatus(302);
        }
        return $handler->handle($request);
    }
}
