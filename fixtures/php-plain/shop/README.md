<!--
  Orange - static analyser (Part 1): source code to a YAML test plan
  Author: Rhythm113
-->
# Fixture: php-plain/shop

A small plain-PHP shop written for Orange's tests. It is never run. The web
root is `public/`, which Orange finds by itself (D19): the scan root holds no
PHP file of its own. `inc/` holds the includes, outside the web root.

`expected.yaml` is the ground truth: 20 endpoints (method and path) with
their parameters and access, the 8 PHP files under the web root that are not
endpoints and why, the 2 files that must not be read at all, and the seeded
access-control issues (`vulns`) with their look-alikes (`safe`).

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
| `public/export.php` | BAC-1: login check redirects without exit |
| `public/admin/delete_user.php` | BAC-2: DELETE before the admin check |
| `public/account/email.php` | BAC-3: write with no guard; `settings.php`, `password.php` guarded (safe) |
| `public/admin/stats.php` | BAC-4: admin page with a login check only |
| `public/pages/invoice.php` | BAC-5: guarded only in the front controller; `pages/account.php` refuses direct requests (safe) |
| `public/download.php` | api_key guard (D38) |
| `public/account/password.php` | guard through a predicate function, `is_logged_in()` (D42) |

The code also contains issues that Phase 3 will look for (string-built SQL,
unescaped output). They are there on purpose.
