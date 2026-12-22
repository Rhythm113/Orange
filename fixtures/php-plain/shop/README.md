<!--
  Orange - static analyser (Part 1): source code to a YAML test plan
  Author: Rhythm113
-->
# Fixture: php-plain/shop

A small plain-PHP shop written for Orange's tests. It is never run. The web
root is `public/`, which Orange finds by itself (D19): the scan root holds no
PHP file of its own. `inc/` holds the includes, outside the web root.

`expected.yaml` is the ground truth: 13 endpoints (method and path) with
their parameters, the 8 PHP files under the web root that are not endpoints
and why, and the 2 files that must not be read at all.

| File | What it tests |
|------|---------------|
| `public/index.php` | front controller with a `switch` (D16) |
| `public/pages/*.php` | dispatch targets, not endpoints (D16) |
| `public/partials/header.php`, `footer.php` | partials, not endpoints (D22) |
| `public/partials/nav.php` | included, but reads input itself, so an endpoint (D22) |
| `public/login.php` | positive method check: GET and POST (D23) |
| `public/profile.php` | negative check inside a function: POST only; file upload (D23, D25) |
| `public/download.php` | header parameter, `filter_input` (D25) |
| `public/api/orders.php` | `switch` on the method, JSON body, reads per method (D23, D25) |
| `public/api/ping.php` | `$_REQUEST` (D25) |
| `public/admin/users.php` | reads inside a POST branch, `isset` with a cast (D25) |
| `public/admin/backup/restore.php` | denied by `.htaccess` (D22) |
| `public/includes/legacy.php` | direct-access guard (D22) |
| `public/settings.php` | library file, no output, no input (D22) |
| `public/vendor/`, `public/node_modules/` | skipped (D18) |
| `inc/copyright.inc` | an `.inc` include that must resolve (D26) |
| `inc/functions.php` | a cookie read inside a function reaches every caller (D24) |

The code also contains issues that Phase 3 will look for (string-built SQL,
unescaped output). They are there on purpose.
