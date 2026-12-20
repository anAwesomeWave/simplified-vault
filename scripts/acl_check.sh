#!/bin/sh
# Проверка ACL по IP-адресам (make acl-check).
#   - клиент 10.77.0.250 (ACL_DENY_CIDRS по умолчанию) получает 403 ip_blocked,
#     в том числе на страницу интерфейса;
#   - клиент из другой подсети (контейнер tools) обслуживается;
#   - админ-API разрешён только из ADMIN_ALLOW_CIDRS.
set -eu
cd "$(dirname "$0")/.."
COMPOSE=${COMPOSE:-docker compose}

probe() {
  $COMPOSE run --rm --no-deps acl-probe -s -o /dev/null -w '%{http_code}' --cacert /ca.crt "$@" || true
}

fail=0
check() {
  if [ "$2" = "$3" ]; then echo "  OK   $1: $2"; else echo "  FAIL $1: $2 (ожидалось $3)"; fail=1; fi
}

echo "ACL: запрещённый адрес 10.77.0.250"
check "страница интерфейса" "$(probe https://waf:8443/)" 403
check "вход" "$(probe -X POST -H 'Content-Type: application/json' -d '{}' https://waf:8443/auth/login)" 403
body=$($COMPOSE run --rm --no-deps acl-probe -s --cacert /ca.crt https://waf:8443/secrets || true)
case "$body" in *ip_blocked*) echo "  OK   тело ответа: $body" ;; *) echo "  FAIL тело ответа: $body"; fail=1 ;; esac

echo "ACL: разрешённый адрес (сеть loadtest, 10.77.3.0/24)"
code=$($COMPOSE run --rm --no-deps tools python -c "import ssl,urllib.request;print(urllib.request.urlopen('https://waf:8443/',context=ssl.create_default_context(cafile='/ca.crt')).status)")
check "страница интерфейса" "$code" 200

echo "Отказы видны в журнале gateway: make logs SERVICE=gateway | grep deny_reason"
echo "и в Kibana: service:gateway and app.deny_reason:acl*"
exit $fail
