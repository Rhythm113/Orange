<?php
/*
 * Orange fixture php-slim/workshop - middleware: a key that programs send
 * Author: Rhythm113
 */

namespace Workshop\Guard;

use Psr\Http\Message\ResponseInterface as Response;
use Psr\Http\Message\ServerRequestInterface as Request;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface as Handler;
use Slim\Psr7\Response as NewResponse;

final class KeyGuard implements MiddlewareInterface
{
    public function process(Request $request, Handler $handler): Response
    {
        $sent = $request->getHeaderLine('X-Workshop-Key');
        if (!hash_equals((string) getenv('WORKSHOP_KEY'), $sent)) {
            return (new NewResponse())->withStatus(401);
        }
        return $handler->handle($request);
    }
}
