<?php
/*
 * Orange fixture php-slim/workshop - middleware: one of some roles
 * Author: Rhythm113
 */

namespace Workshop\Guard;

use Psr\Http\Message\ResponseInterface as Response;
use Psr\Http\Message\ServerRequestInterface as Request;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface as Handler;
use Slim\Psr7\Response as NewResponse;

final class RoleGuard implements MiddlewareInterface
{
    private array $roles;

    public function __construct(string ...$roles)
    {
        $this->roles = $roles;
    }

    public function process(Request $request, Handler $handler): Response
    {
        if (!in_array($_SESSION['role'] ?? '', $this->roles, true)) {
            return (new NewResponse())->withStatus(403);
        }
        return $handler->handle($request);
    }
}
