#!/bin/sh
# Управление сертификатами TLS simple-vault: локальный УЦ, сертификат WAF, CRL.
#
#   sh scripts/tls.sh init            УЦ и сертификат сервера, если их ещё нет
#   sh scripts/tls.sh rotate          плановая замена: новый ключ и сертификат + reload WAF
#   sh scripts/tls.sh revoke [SERIAL] отзыв (по умолчанию — текущий сертификат),
#                                     новый CRL; для текущего — сразу выпуск замены
#   sh scripts/tls.sh crl             перевыпуск CRL (срок действия 30 дней)
#   sh scripts/tls.sh status          текущий сертификат, срок, SAN, отозванные
#
# Файлы (каталог .secrets/ закрыт для чтения посторонними, 0700):
#   .secrets/tls/ca/        ключ и база УЦ (index.txt, serial, crlnumber) — никуда не монтируется
#   .secrets/tls/server/    server.crt (сертификат + цепочка) и server.key -> WAF /etc/nginx/tls
#   .secrets/tls/public/    ca.crt и ca.crl -> WAF /etc/nginx/pki (http://localhost/pki/...)
#   .secrets/tls/archive/   выведенные из работы сертификаты (по серийному номеру)
set -eu
cd "$(dirname "$0")/.."
umask 077

COMPOSE=${COMPOSE:-docker compose}
TLS=.secrets/tls
CA=$TLS/ca
CNF=deploy/tls/openssl.cnf

env_value() {
  # Значение из окружения, затем из .env, затем значение по умолчанию.
  eval "current=\${$1:-}"
  if [ -n "$current" ]; then echo "$current"; return; fi
  if [ -f .env ]; then
    line=$(grep -E "^$1=" .env | tail -n 1 || true)
    if [ -n "$line" ]; then echo "${line#*=}" | tr -d "\"'"; return; fi
  fi
  echo "$2"
}

HTTP_PORT=$(env_value HTTP_PORT 80)
TLS_HOSTNAMES=$(env_value TLS_HOSTNAMES localhost)
CRL_HOST=$(echo "$TLS_HOSTNAMES" | cut -d, -f1)
if [ "$HTTP_PORT" = 80 ]; then
  TLS_CRL_URL="http://$CRL_HOST/pki/ca.crl"
else
  TLS_CRL_URL="http://$CRL_HOST:$HTTP_PORT/pki/ca.crl"
fi
# localhost, 127.0.0.1 и имя контейнера WAF нужны всегда: на них ходят браузер,
# служебные интерфейсы на 127.0.0.1 и проверки изнутри Docker-сетей.
san="DNS:waf,IP:127.0.0.1,IP:::1"
for name in $(echo "localhost,$TLS_HOSTNAMES" | tr ',' ' '); do
  case "$name" in
    *[!0-9.]*) case "$name" in *:*) entry="IP:$name" ;; *) entry="DNS:$name" ;; esac ;;
    *) entry="IP:$name" ;;
  esac
  case ",$san," in *",$entry,"*) ;; *) san="$san,$entry" ;; esac
done
TLS_SAN=$san
TLS_CA_DIR=$CA
export TLS_SAN TLS_CRL_URL TLS_CA_DIR

publish() {
  # Права 0444: файлы монтируются в контейнер WAF (пользователь nginx);
  # от остальных пользователей хоста их закрывает каталог .secrets (0700).
  mkdir -p "$TLS/public"
  rm -f "$TLS/public/ca.crt"
  cp "$CA/ca.crt" "$TLS/public/ca.crt"
  chmod 755 "$TLS" "$TLS/public" "$TLS/server" 2>/dev/null || true
  chmod 444 "$TLS/public/ca.crt"
}

make_ca() {
  mkdir -p "$CA/newcerts" "$TLS/server" "$TLS/archive"
  chmod 700 "$CA"
  : > "$CA/index.txt"
  echo 1000 > "$CA/serial"
  echo 1000 > "$CA/crlnumber"
  openssl ecparam -name prime256v1 -genkey -noout -out "$CA/ca.key"
  chmod 400 "$CA/ca.key"
  openssl req -config "$CNF" -new -x509 -sha256 -days 3650 -key "$CA/ca.key" \
    -subj "/O=simple-vault/CN=simple-vault local CA" -extensions ca_ext -out "$CA/ca.crt"
  publish
  echo "Создан локальный УЦ: $CA/ca.crt (действует 10 лет)."
}

gen_crl() {
  mkdir -p "$TLS/public"
  rm -f "$TLS/public/ca.crl"
  openssl ca -config "$CNF" -gencrl -out "$TLS/public/ca.crl" 2>/dev/null
  chmod 444 "$TLS/public/ca.crl"
}

# Выпуск нового ключа и сертификата сервера. Файлы перезаписываются на месте:
# WAF видит каталог целиком, и nginx -s reload подхватывает новую пару.
issue() {
  work=$(mktemp -d "$TLS/.issue.XXXXXX")
  trap 'rm -rf "$work"' EXIT HUP INT TERM
  openssl ecparam -name prime256v1 -genkey -noout -out "$work/server.key"
  openssl req -config "$CNF" -new -key "$work/server.key" -subj "/O=simple-vault/CN=$CRL_HOST" -out "$work/server.csr"
  openssl ca -config "$CNF" -batch -notext -extensions server_ext -in "$work/server.csr" -out "$work/leaf.crt" 2>/dev/null
  if [ -f "$TLS/server/server.crt" ]; then
    old=$(openssl x509 -in "$TLS/server/server.crt" -noout -serial | cut -d= -f2)
    cp "$TLS/server/server.crt" "$TLS/archive/$old.crt"
  fi
  mkdir -p "$TLS/server"
  chmod 755 "$TLS/server"
  # Сначала ключ, потом сертификат: chmod 0444 нужен пользователю nginx в контейнере.
  for file in "$TLS/server/server.key" "$TLS/server/server.crt"; do
    if [ -f "$file" ]; then chmod 600 "$file"; fi
  done
  cat "$work/server.key" > "$TLS/server/server.key"
  cat "$work/leaf.crt" "$CA/ca.crt" > "$TLS/server/server.crt"
  chmod 444 "$TLS/server/server.key" "$TLS/server/server.crt"
  rm -rf "$work"
  trap - EXIT HUP INT TERM
  gen_crl
  serial=$(openssl x509 -in "$TLS/server/server.crt" -noout -serial | cut -d= -f2)
  echo "Выпущен сертификат сервера, серийный номер $serial; SAN: $TLS_SAN"
}

reload_waf() {
  if $COMPOSE ps --status running --services 2>/dev/null | grep -qx waf; then
    $COMPOSE exec -T waf nginx -t -q
    $COMPOSE exec -T waf nginx -s reload
    echo "WAF перечитал сертификат (nginx -s reload, соединения не разрываются)."
  else
    echo "WAF не запущен: новый сертификат будет использован при старте."
  fi
}

case "${1:-}" in
  init)
    if [ ! -f "$CA/ca.key" ]; then
      if [ -f "$CA/ca.crt" ]; then
        echo "Нет ключа УЦ $CA/ca.key при существующем ca.crt: восстановите ключ или удалите $TLS." >&2
        exit 1
      fi
      make_ca
    fi
    publish
    if [ ! -f "$TLS/server/server.crt" ] || [ ! -f "$TLS/server/server.key" ]; then
      issue
    elif ! openssl x509 -checkend 2592000 -noout -in "$TLS/server/server.crt" >/dev/null; then
      echo "Сертификат сервера истекает в ближайшие 30 дней: выполните make tls-rotate." >&2
    fi
    [ -f "$TLS/public/ca.crl" ] || gen_crl
    ;;
  rotate)
    issue
    reload_waf
    ;;
  revoke)
    target=${2:-current}
    if [ "$target" = current ]; then
      file=$TLS/server/server.crt
    else
      file=$CA/newcerts/$(echo "$target" | tr 'a-f' 'A-F').pem
    fi
    [ -f "$file" ] || { echo "Сертификат $target не найден в $CA/newcerts" >&2; exit 1; }
    serial=$(openssl x509 -in "$file" -noout -serial | cut -d= -f2)
    if awk -F'\t' -v s="$serial" '$1 == "R" && $4 == s { found = 1 } END { exit !found }' "$CA/index.txt"; then
      echo "Сертификат $serial уже отозван." >&2
      exit 1
    fi
    reason=${REASON:-keyCompromise}
    # Только первый сертификат из файла (в server.crt дальше идёт сертификат УЦ).
    leaf=$(mktemp "$TLS/.revoke.XXXXXX")
    openssl x509 -in "$file" -out "$leaf"
    openssl ca -config "$CNF" -revoke "$leaf" -crl_reason "$reason" 2>/dev/null
    rm -f "$leaf"
    gen_crl
    echo "Сертификат $serial отозван (причина: $reason), CRL обновлён: $TLS/public/ca.crl"
    if [ "$target" = current ]; then
      issue
      reload_waf
    fi
    ;;
  crl)
    gen_crl
    echo "CRL перевыпущен: $TLS/public/ca.crl"
    openssl crl -in "$TLS/public/ca.crl" -noout -lastupdate -nextupdate
    ;;
  status)
    openssl x509 -in "$TLS/server/server.crt" -noout -subject -serial -startdate -enddate -ext subjectAltName
    openssl crl -in "$TLS/public/ca.crl" -noout -lastupdate -nextupdate
    echo "Отозванные сертификаты (index.txt, статус R):"
    grep '^R' "$CA/index.txt" || echo "  нет"
    if openssl verify -crl_check -CAfile "$CA/ca.crt" -CRLfile "$TLS/public/ca.crl" "$TLS/server/server.crt" >/dev/null 2>&1; then
      echo "Проверка цепочки и CRL: сертификат действителен."
    else
      echo "Проверка цепочки и CRL: сертификат НЕДЕЙСТВИТЕЛЕН — выполните make tls-rotate." >&2
      exit 1
    fi
    ;;
  *)
    sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
