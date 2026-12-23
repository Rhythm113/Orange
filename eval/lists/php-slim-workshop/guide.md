# How this project works

Orange wrote this file with the help of a model. A model makes mistakes, so please read it.
Correct a line, save, and run Orange again: your file is used and never written over.
Delete the file to let the model start again.

Lines that start with "-" are read by Orange. Write "none" when there is nothing.

## Settings

- framework: Slim 4
- folders with pages: src/Http
- folders a visitor cannot open directly: app, public, src/Guard, src/Store
- files with a table of addresses: app/routes.php, public/index.php
- files that run before every page: none
- page for the address /: none
- address of a function without an entry in a table: none
- letters of folder and class in the address: all small
- ending of the class name that is not in the address: none
- beginning of the function name that is not in the address: none
- function name that is not in the address: none
- function names that start like this are no pages: none
- function that gets every address of its class: none
- function names end in the HTTP method: no
- functions and classes that check a login or a role: LoginGuard, RoleGuard

Letters can be: all small, as in the code, first letter small, small with dashes.
An address is built from {folder}, {class}, {function} and {arguments}.

## Values of the visitor

Calls that give back something the visitor sent, and where it comes from: query, form, path, cookie, header, file, any.

- $request->getQueryParams: query
- $request->getParsedBody: form
- $request->getCookieParams: cookie
- $request->getHeaderLine: header
- $request->getUploadedFiles: file

## What calls do

Orange follows the values of the visitor to these calls. A call that is not listed does none of this.
What a call can do:

* runs its text as a database query
* picks database records by these values
* saves or deletes database records
* shows a template file
* writes this text to the page
* sends the visitor to this address and ends the request
* sends the visitor to this address and goes on
* ends the request
* opens a file with this name
* writes or deletes a file with this name
* runs this text as a command or as code
* makes text safe for HTML
* makes text safe for a database query
* gives back what the session keeps

- $app->get: runs this text as a command or as code
- $app->group: runs this text as a command or as code
- $app->map: runs this text as a command or as code
- $app->post: runs this text as a command or as code
- $group->add: runs this text as a command or as code
- $group->delete: runs this text as a command or as code
- $group->get: runs this text as a command or as code
- $group->group: runs this text as a command or as code
- $group->post: runs this text as a command or as code
- $group->put: runs this text as a command or as code
- $handler->handle: runs this text as a command or as code
- $people->get: runs this text as a command or as code
- $people->patch: runs this text as a command or as code
- $request->getMethod: runs its text as a database query
- $response->write: writes this text to the page
- ->add: runs this text as a command or as code
- ->addBodyParsingMiddleware: runs this text as a command or as code
- ->addRoutingMiddleware: runs this text as a command or as code
- ->delete: runs this text as a command or as code
- ->get: runs this text as a command or as code
- ->group: runs this text as a command or as code
- ->moveTo: writes or deletes a file with this name
- ->patch: runs this text as a command or as code
- ->post: runs this text as a command or as code
- ->put: runs this text as a command or as code
- ->run: runs this text as a command or as code
- ->withStatus: ends the request
- ->write: writes this text to the page

## In words

This text is given to the model with every question about a page.

This framework uses the Slim Router to match incoming requests against defined route patterns; if no explicit route matches an address (e.g., GET /parts/{id}), it falls back to a default handler or triggers a 404. Special method names like `get`, `post`, `put`, and `delete` are treated as HTTP verb handlers within a class, where the first argument defines the path and subsequent arguments define the callback function (e.g., `get('/parts/{id}', 'showPart')`) to handle that specific request.
