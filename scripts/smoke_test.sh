#!/usr/bin/env bash
# Post-deployment smoke test through the public edge. Used by CI and by Linux/macOS developers.
#   bash scripts/smoke_test.sh [https-base] [http-base]
set -u
base="${1:-https://localhost:8443}"
plain="${2:-http://localhost:8080}"
fail=0

expect() {  # description, command...
  local description="$1"; shift
  if "$@" >/dev/null 2>&1; then echo "PASS  $description"; else echo "FAIL  $description"; fail=1; fi
}
eq()       { [ "$1" = "$2" ]; }
contains() { printf '%s' "$1" | grep -qi -- "$2"; }
lacks()    { ! contains "$1" "$2"; }

headers="$(curl -sk -D - -o /dev/null "$base/login/")"
cookie="$(printf '%s' "$headers" | grep -i '^set-cookie: csrftoken=' || true)"
expect "login page returns 200"                 contains "$(printf '%s' "$headers" | head -1)" " 200"
expect "HTTP redirects to HTTPS"                eq "$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' "$plain/")" "301 https://localhost:8443/"
expect "unauthenticated root redirects to login" eq "$(curl -sk -o /dev/null -w '%{http_code}' "$base/")" "302"
expect "Django admin is not reachable"          eq "$(curl -sk -o /dev/null -w '%{http_code}' "$base/admin/")" "404"
expect "health probe is not exposed"            eq "$(curl -sk -o /dev/null -w '%{http_code}' "$base/healthz/")" "404"
expect "CSP header present"                     contains "$headers" "^content-security-policy: default-src 'none'"
expect "nosniff header present"                 contains "$headers" "^x-content-type-options: nosniff"
expect "frame denial header present"            contains "$headers" "^x-frame-options: DENY"
expect "referrer policy present"                contains "$headers" "^referrer-policy: same-origin"
expect "permissions policy present"             contains "$headers" "^permissions-policy:"
expect "responses are not cacheable"            contains "$headers" "^cache-control:.*no-store"
expect "HSTS header present"                    contains "$headers" "^strict-transport-security: max-age="
expect "server version not disclosed"           lacks "$headers" "^server: nginx/"
expect "CSRF cookie is Secure"                  contains "$cookie" "; *secure"
expect "CSRF cookie is SameSite=Lax"            contains "$cookie" "samesite=lax"

# A real database round trip as the restricted application role: a failed login writes a throttle row and an
# audit event, which exercises the audit append (advisory lock + INSERT) under the least-privilege role.
jar="$(mktemp)"
curl -sk -c "$jar" -o /dev/null "$base/login/"
token="$(awk '$6 == "csrftoken" { print $7 }' "$jar")"
code="$(curl -sk -b "$jar" -o /dev/null -w '%{http_code}' -H "Referer: $base/login/" -H "Origin: $base" \
        --data-urlencode "csrfmiddlewaretoken=$token" -d "username=smoke-test&password=wrong-password-123" "$base/login/")"
expect "login form round trip works (audit write succeeds as app role)" eq "$code" "200"
rm -f "$jar"

# Database-level protection of the audit table, proven with the application's own credentials.
if [ -f secrets/db_app_password.txt ]; then
  app_pw="$(cat secrets/db_app_password.txt)"
  psql_app() { docker compose exec -T -e PGPASSWORD="$app_pw" db psql -U casevault_app -d casevault -c "$1" 2>&1 || true; }
  expect "app role can read the audit table"           contains "$(psql_app 'SELECT count(*) FROM audit_auditevent')" "count"
  expect "app role cannot UPDATE the audit table"      contains "$(psql_app "UPDATE audit_auditevent SET action = 'x'")" "permission denied"
  expect "app role cannot DELETE from the audit table" contains "$(psql_app 'DELETE FROM audit_auditevent')" "permission denied"
  expect "app role cannot TRUNCATE the audit table"    contains "$(psql_app 'TRUNCATE audit_auditevent')" "permission denied"
fi

# Oversized upload is refused at the edge, before Django sees it.
expect "oversized body is rejected (413)" eq "$(head -c 12582912 /dev/zero | curl -sk -o /dev/null -w '%{http_code}' --max-time 30 -X POST --data-binary @- "$base/login/")" "413"

# Run last: this deliberately trips the edge rate limit on /login/.
codes="$(for _ in $(seq 1 25); do curl -sk -o /dev/null -w '%{http_code}\n' -X POST "$base/login/"; done)"
expect "edge rate limit returns 429 on rapid login attempts" contains "$codes" "429"

[ "$fail" -eq 0 ] && echo "ALL CHECKS PASSED" || echo "SOME CHECKS FAILED"
exit "$fail"
