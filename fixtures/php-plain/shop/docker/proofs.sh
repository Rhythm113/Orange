#!/usr/bin/env bash
# Orange - static analyser (Part 1): source code to a YAML test plan
# Author: Rhythm113
#
# Proof requests for the php-plain/shop fixture (D48, AC3.7). Starts the
# fixture in Docker (local only, port 127.0.0.1:8088), sends one request
# per seeded issue of expected.yaml and checks the signal that confirms it,
# then one request per rule against a safe look-alike that must not show
# it. The containers and their data are removed at the end.
#
# Every account, password and key used here is a fixture-only test value.
#
# usage: fixtures/php-plain/shop/docker/proofs.sh
set -uo pipefail

cd "$(dirname "$0")"
BASE="http://127.0.0.1:8088"
KEY="fixture-download-test-value"
STAMP="$$"
WORK="$(mktemp -d)"
PASS=0
FAIL=0

compose() { docker compose -f compose.yaml "$@"; }
cleanup() {
  compose down -v >/dev/null 2>&1
  rm -rf "$WORK"
}

command -v docker >/dev/null 2>&1 || { echo "proofs: docker not found" >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "proofs: Docker is not running; start Docker Desktop" >&2; exit 1; }
trap cleanup EXIT

echo "proofs: starting the fixture"
compose up -d --build --wait >/dev/null || { echo "proofs: the fixture did not start" >&2; compose logs --tail 40 >&2; exit 1; }
for _ in $(seq 1 60); do
  curl -s -o /dev/null "$BASE/login.php" && break
  sleep 1
done

check() {
  local name="$1"
  shift
  if "$@"; then
    echo "PASS  $name"
    PASS=$((PASS + 1))
  else
    echo "FAIL  $name"
    FAIL=$((FAIL + 1))
  fi
}

# A logged-in cookie jar for one of the test users.
login() {
  local jar="$WORK/$1.jar"
  curl -s -c "$jar" -b "$jar" -o /dev/null --data-urlencode "user=$1" --data-urlencode "password=$1-fixture-pass" "$BASE/login.php"
  echo "$jar"
}
get() { curl -s -G "$@"; }
location() { curl -s -o /dev/null -D - "$@" | tr -d '\r' | awk -F': ' 'tolower($1)=="location" {print $2}'; }
code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
sql() { compose exec -T db mariadb -ushop -pfixture-db-test-value shop -N -e "$1" 2>/dev/null | tr -d '\r'; }
has() { grep -qF -- "$2" <<<"$1"; }
lacks() { ! grep -qF -- "$2" <<<"$1"; }
count() { grep -o -- "$2" <<<"$1" | wc -l | tr -d ' '; }

ALICE="$(login alice)"
ADMIN="$(login admin)"

# --- seeded issues: the signal must show -------------------------------------

p_sqli_orders() {
  local a b
  a="$(get "$BASE/api/orders.php" --data-urlencode "status=nomatch")"
  b="$(get "$BASE/api/orders.php" --data-urlencode "status=x' OR '1'='1")"
  [ "$(count "$b" '"id"')" -gt "$(count "$a" '"id"')" ]
}
p_sqli_export() { has "$(get "$BASE/export.php" --data-urlencode "status=x' OR '1'='1")" "Exported 2 orders"; }
p_sqli_users() { [ "$(code -b "$ADMIN" --data-urlencode "user_id=1" --data-urlencode "role='" "$BASE/admin/users.php")" = "500" ]; }
p_sqli_monthly() { has "$(get "$BASE/reports/monthly.php" --data-urlencode "month=x' OR '1'='1")" "2 orders"; }
p_xss_search() { has "$(get "$BASE/index.php" --data-urlencode "page=search" --data-urlencode "q=<script>orange$STAMP</script>")" "<script>orange$STAMP</script>"; }
p_xss_debug() { has "$(curl -s --data-urlencode "f=<b>orange$STAMP</b>" "$BASE/debug.php")" "<b>orange$STAMP</b>"; }
p_rce_ping() { has "$(get "$BASE/tools/ping.php" --data-urlencode 'host=127.0.0.1; echo ORANGE$((6*7))')" "ORANGE42"; }
p_rce_calc() { has "$(get "$BASE/tools/calc.php" --data-urlencode "expr=strrev('EGNARO')")" "ORANGE"; }
p_path_download() { has "$(get -H "X-Api-Key: $KEY" "$BASE/download.php" --data-urlencode "name=../inc/config.php")" "DB_NAME"; }
p_path_show() { has "$(get "$BASE/files/show.php" --data-urlencode "doc=../inc/config.php")" "DB_NAME"; }
p_deser_import() { has "$(curl -s --data-urlencode 'payload=O:8:"stdClass":0:{}' "$BASE/api/import.php")" '"object"'; }
p_deser_prefs() { has "$(curl -s -b 'prefs=O%3A8%3A%22stdClass%22%3A0%3A%7B%7D' "$BASE/prefs.php")" "Theme: object"; }
p_redir_login() {
  [ "$(location --data-urlencode "user=bob" --data-urlencode "password=bob-fixture-pass" "$BASE/login.php?next=https%3A%2F%2Fexample.org%2Forange")" = "https://example.org/orange" ]
}
p_redir_out() { [ "$(location -G "$BASE/out.php" --data-urlencode "url=https://example.org/orange")" = "https://example.org/orange" ]; }
p_ctx_id() {
  has "$(get "$BASE/product.php" --data-urlencode "id=0 OR 1=1")" "Orange Juice" &&
    has "$(get "$BASE/product.php" --data-urlencode "id=999")" "Not found"
}
p_ctx_back() { has "$(get "$BASE/product.php" --data-urlencode "back=javascript:alert(1)")" 'href="javascript:alert(1)"'; }
p_idor_invoice() { has "$(get -b "$ALICE" "$BASE/index.php" --data-urlencode "page=invoice" --data-urlencode "id=2")" "INV-BOB-1"; }
p_idor_order() { has "$(get -b "$ALICE" "$BASE/account/order.php" --data-urlencode "id=2")" "bob secret order"; }
p_bac1_export() { has "$(curl -s "$BASE/export.php")" "Exported"; }
p_bac2_delete() {
  curl -s -o /dev/null -b "$ALICE" --data-urlencode "user_id=3" "$BASE/admin/delete_user.php"
  [ "$(sql 'SELECT COUNT(*) FROM users WHERE id = 3')" = "0" ]
}
p_bac3_email() {
  curl -s -o /dev/null --data-urlencode "user_id=2" --data-urlencode "email=orange$STAMP@example.org" "$BASE/account/email.php"
  [ "$(sql 'SELECT email FROM users WHERE id = 2')" = "orange$STAMP@example.org" ]
}
p_bac4_stats() { has "$(curl -s -b "$ALICE" "$BASE/admin/stats.php")" "users"; }
p_bac5_page() { has "$(get "$BASE/pages/invoice.php" --data-urlencode "id=1")" "INV-ALICE-1"; }

check "SQLI-1  GET  /api/orders.php status" p_sqli_orders
check "SQLI-1  GET  /export.php status" p_sqli_export
check "SQLI-1  POST /admin/users.php role" p_sqli_users
check "SQLI-1  GET  /reports/monthly.php month" p_sqli_monthly
check "XSS-1   GET  /index.php q" p_xss_search
check "XSS-1   POST /debug.php *" p_xss_debug
check "RCE-1   GET  /tools/ping.php host" p_rce_ping
check "RCE-1   GET  /tools/calc.php expr" p_rce_calc
check "PATH-1  GET  /download.php name" p_path_download
check "PATH-1  GET  /files/show.php doc" p_path_show
check "DESER-1 POST /api/import.php payload" p_deser_import
check "DESER-1 GET  /prefs.php prefs" p_deser_prefs
check "REDIR-1 POST /login.php next" p_redir_login
check "REDIR-1 GET  /out.php url" p_redir_out
check "CTX-1   GET  /product.php id" p_ctx_id
check "CTX-1   GET  /product.php back" p_ctx_back
check "IDOR-1  GET  /index.php id" p_idor_invoice
check "IDOR-1  GET  /account/order.php id" p_idor_order
check "BAC-1   GET  /export.php" p_bac1_export
check "BAC-2   POST /admin/delete_user.php" p_bac2_delete
check "BAC-3   POST /account/email.php" p_bac3_email
check "BAC-4   GET  /admin/stats.php" p_bac4_stats
check "BAC-5   GET  /pages/invoice.php" p_bac5_page
SEEDED_PASS=$PASS
SEEDED_FAIL=$FAIL

# --- safe look-alikes: the signal must not show ------------------------------

s_sqli() { has "$(get "$BASE/product.php" --data-urlencode "sku=x' OR '1'='1")" "Not found"; }
s_xss() {
  local b
  b="$(curl -s --data-urlencode "f=<b>orange$STAMP</b>" "$BASE/debug_safe.php")"
  lacks "$b" "<b>orange$STAMP</b>" && has "$b" "&lt;b&gt;orange$STAMP"
}
s_rce() { lacks "$(get "$BASE/tools/ping_safe.php" --data-urlencode 'host=127.0.0.1; echo ORANGE$((6*7))')" "ORANGE42"; }
s_path() { lacks "$(get "$BASE/files/view.php" --data-urlencode "name=../inc/config.php")" "DB_NAME"; }
s_path_upload() {
  printf 'orange' >"$WORK/proof.txt"
  # From inside $WORK: Git Bash does not convert a /tmp path inside "avatar=@...".
  (cd "$WORK" && curl -s -o /dev/null -b alice.jar -F "display_name=a" -F "avatar=@proof.txt;filename=../orange$STAMP.txt" "$BASE/profile.php")
  [ "$(code "$BASE/orange$STAMP.txt")" != "200" ] && [ "$(code "$BASE/uploads/orange$STAMP.txt")" = "200" ]
}
s_deser() { lacks "$(curl -s --data-urlencode 'payload=O:8:"stdClass":0:{}' "$BASE/api/import_json.php")" '"object"'; }
s_redir() { [[ "$(location -G "$BASE/go.php" --data-urlencode "to=https://example.org")" == /index.php* ]]; }
s_ctx() { lacks "$(get "$BASE/product.php" --data-urlencode 'q=" onmouseover="alert(1)')" '" onmouseover="alert(1)'; }
s_idor() { has "$(get -b "$ALICE" "$BASE/account/my_order.php" --data-urlencode "id=2")" "No such order"; }
s_bac1() { [ -z "$(curl -s "$BASE/profile.php" -d 'display_name=x')" ]; }
s_bac2() {
  [ "$(code -b "$ALICE" --data-urlencode "user_id=1" --data-urlencode "role=admin" "$BASE/admin/users.php")" = "403" ] &&
    [ "$(sql 'SELECT role FROM users WHERE id = 1')" = "user" ]
}
s_bac3() {
  [[ "$(location --data-urlencode "theme=orange$STAMP" "$BASE/account/settings.php")" == /login.php* ]] &&
    [ "$(sql "SELECT COUNT(*) FROM users WHERE theme = 'orange$STAMP'")" = "0" ]
}
s_bac4() { [ "$(code -b "$ALICE" "$BASE/admin/users.php")" = "403" ]; }
s_bac5() { has "$(curl -s "$BASE/pages/account.php")" "No direct access"; }

check "safe SQLI-1  GET  /product.php sku" s_sqli
check "safe XSS-1   POST /debug_safe.php" s_xss
check "safe RCE-1   GET  /tools/ping_safe.php host" s_rce
check "safe PATH-1  GET  /files/view.php name" s_path
check "safe PATH-1  POST /profile.php avatar" s_path_upload
check "safe DESER-1 POST /api/import_json.php payload" s_deser
check "safe REDIR-1 GET  /go.php to" s_redir
check "safe CTX-1   GET  /product.php q" s_ctx
check "safe IDOR-1  GET  /account/my_order.php id" s_idor
check "safe BAC-1   POST /profile.php" s_bac1
check "safe BAC-2   POST /admin/users.php (non-admin)" s_bac2
check "safe BAC-3   POST /account/settings.php" s_bac3
check "safe BAC-4   GET  /admin/users.php (non-admin)" s_bac4
check "safe BAC-5   GET  /pages/account.php" s_bac5

echo "proofs: seeded $SEEDED_PASS confirmed, $SEEDED_FAIL not; safe $((PASS - SEEDED_PASS)) held, $((FAIL - SEEDED_FAIL)) did not"
[ "$FAIL" -eq 0 ]
