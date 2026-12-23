<?php
/*
 * Orange fixture php-slim/workshop - orders of the logged-in customer
 * Author: Rhythm113
 */

namespace Workshop\Http;

use Psr\Http\Message\ResponseInterface as Response;
use Psr\Http\Message\ServerRequestInterface as Request;
use Workshop\Store\Orders;

final class OrderController
{
    public function __construct(private Orders $orders)
    {
    }

    public function list(Request $request, Response $response): Response
    {
        $query = $request->getQueryParams();
        $state = $query['state'] ?? 'open';
        $page = (int) ($query['page'] ?? 1);
        return $this->json($response, $this->orders->of((int) $_SESSION['account'], $state, $page));
    }

    public function create(Request $request, Response $response): Response
    {
        $form = $request->getParsedBody();
        $id = $this->orders->add((int) $_SESSION['account'], $form['device'] ?? '', $form['fault'] ?? '');
        return $response->withHeader('Location', '/orders/' . $id)->withStatus(303);
    }

    public function show(Request $request, Response $response, array $args): Response
    {
        return $this->json($response, $this->orders->one((int) $args['id']));
    }

    public function invoice(Request $request, Response $response, array $args): Response
    {
        $order = $this->orders->one((int) $args['id']);
        if ($order === null || (int) $order['account'] !== (int) $_SESSION['account']) {
            return $response->withStatus(404);
        }
        return $this->json($response, $order);
    }

    public function cancel(Request $request, Response $response, array $args): Response
    {
        $this->orders->cancel((int) $args['id'], (int) $_SESSION['account']);
        return $response->withStatus(204);
    }

    public function photo(Request $request, Response $response, array $args): Response
    {
        $photo = $request->getUploadedFiles()['photo'] ?? null;
        if ($photo !== null) {
            $photo->moveTo(__DIR__ . '/../../var/photos/' . (int) $args['id'] . '.jpg');
        }
        return $response->withStatus(204);
    }

    public function remove(Request $request, Response $response, array $args): Response
    {
        $this->orders->remove((int) $args['id']);
        return $response->withStatus(204);
    }

    private function json(Response $response, mixed $data): Response
    {
        $response->getBody()->write((string) json_encode($data));
        return $response->withHeader('Content-Type', 'application/json');
    }
}
