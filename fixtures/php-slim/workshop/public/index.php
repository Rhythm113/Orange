<?php
/*
 * Orange fixture php-slim/workshop - the only file a visitor opens; every address goes through it
 * Author: Rhythm113
 */

declare(strict_types=1);

use Slim\Factory\AppFactory;

require __DIR__ . '/../vendor/autoload.php';

session_start();

$app = AppFactory::create();
$app->addBodyParsingMiddleware();
$app->addRoutingMiddleware();
$routes = require __DIR__ . '/../app/routes.php';
$routes($app);
$app->run();
