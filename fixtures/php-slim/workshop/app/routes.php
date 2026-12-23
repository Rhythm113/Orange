<?php
/*
 * Orange fixture php-slim/workshop - all addresses
 * Author: Rhythm113
 */

declare(strict_types=1);

use Psr\Http\Message\ResponseInterface as Response;
use Psr\Http\Message\ServerRequestInterface as Request;
use Slim\App;
use Slim\Routing\RouteCollectorProxy as Group;
use Workshop\Guard\KeyGuard;
use Workshop\Guard\LoginGuard;
use Workshop\Guard\RoleGuard;
use Workshop\Http\AccountController;
use Workshop\Http\BasketController;
use Workshop\Http\FileController;
use Workshop\Http\HomePage;
use Workshop\Http\OrderController;
use Workshop\Http\PartController;
use Workshop\Http\StaffController;

return function (App $app): void {
    $app->get('/', HomePage::class);
    $app->map(['GET', 'POST'], '/login', AccountController::class . ':login');
    $app->get('/logout', AccountController::class . ':logout');
    $app->get('/hello', HomePage::class . ':hello');
    $app->get('/greet', HomePage::class . ':greet');
    $app->get('/leave', HomePage::class . ':leave');
    $app->get('/language', HomePage::class . ':language');

    $app->get('/basket', BasketController::class . ':show');
    $app->post('/basket', BasketController::class . ':load');
    $app->get('/basket/old', BasketController::class . ':old');

    $app->get('/health', function (Request $request, Response $response) {
        $response->getBody()->write('ok');
        return $response;
    });

    $app->group('/orders', function (Group $group) {
        $group->get('', OrderController::class . ':list');
        $group->post('', OrderController::class . ':create');
        $group->get('/{id:[0-9]+}', OrderController::class . ':show');
        $group->get('/{id:[0-9]+}/invoice', OrderController::class . ':invoice');
        $group->post('/{id:[0-9]+}/cancel', OrderController::class . ':cancel');
        $group->post('/{id:[0-9]+}/photo', OrderController::class . ':photo');
        $group->delete('/{id:[0-9]+}', OrderController::class . ':remove')->add(new RoleGuard('manager'));
    })->add(LoginGuard::class);

    $app->group('/staff', function (Group $group) {
        $group->get('/wages/{year}', StaffController::class . ':wages');
        $group->post('/label', StaffController::class . ':label');
        $group->post('/ticket', StaffController::class . ':ticket');
        $group->get('/disk', StaffController::class . ':disk');
        $group->group('/people', function (Group $people) {
            $people->get('', StaffController::class . ':people');
            $people->patch('/{person}', StaffController::class . ':change');
        });
    })->add(new RoleGuard('manager', 'owner'));

    $app->group('/api/v1', function (Group $group) {
        $group->get('/parts', PartController::class . ':list');
        $group->put('/parts/{sku}', PartController::class . ':update');
    })->add(KeyGuard::class);

    // $app->get('/debug', StaffController::class . ':debug');
    $app->get('/files/{name}', FileController::class . ':download');
    $app->get('/manuals', FileController::class . ':manual');
    $app->get('/drawings', FileController::class . ':drawing');
    $app->get('/search', PartController::class . ':search');
    $app->get('/makers', PartController::class . ':makers');
    $app->get('/stock', PartController::class . ':stock');
    $app->get('/export/wages/{year}', StaffController::class . ':wages');
};
