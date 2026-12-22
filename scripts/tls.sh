#!/bin/sh
# Локальный удостоверяющий центр (УЦ) подписывает сертификат nginx и список отзыва (CRL).
# make init создаёт УЦ, сертификат nginx и CRL. make tls-status проверяет их.
set -eu
cd "$(dirname "$0")/.."
umask 077

TLS=.secrets/tls
CA=$TLS/ca
SERVER=$TLS/server
PUBLIC=$TLS/public
CONFIG=deploy/tls/openssl.cnf
COMPOSE=${COMPOSE:-docker compose}

# При повторном make init сохраняем ключи, сертификаты и историю выдачи.
init_tls() {
  mkdir -p "$SERVER" "$PUBLIC" "$TLS/archive"
  # Контейнеру nginx нужен доступ к server и public. Каталог .secrets закрыт на хосте.
  chmod 755 "$TLS" "$SERVER" "$PUBLIC"
  if [ ! -d "$CA" ] && [ ! -f "$SERVER/server.crt" ]; then
    create_ca
  elif [ ! -s "$CA/ca.key" ] || [ ! -s "$CA/ca.crt" ]; then
    echo "УЦ повреждён. Восстановите ca.key и ca.crt из резервной копии." >&2
    exit 1
  fi
  install -m 444 "$CA/ca.crt" "$PUBLIC/ca.crt"

  if [ ! -f "$SERVER/server.crt" ] || [ ! -f "$SERVER/server.key" ]; then
    issue_server_cert
  elif ! openssl x509 -in "$SERVER/server.crt" -noout -checkend $((30 * 86400)) >/dev/null; then
    echo "Сертификат истекает в ближайшие 30 дней. Выполните make tls-rotate." >&2
  fi
  if [ ! -f "$PUBLIC/ca.crl" ]; then publish_crl; fi
}

# 1. Один раз создаём корневой ключ, сертификат УЦ и журнал выдачи.
create_ca() {
  mkdir -p "$CA/newcerts"
  touch "$CA/index.txt"
  echo 1000 > "$CA/serial"
  echo 1000 > "$CA/crlnumber"

  openssl ecparam -name prime256v1 -genkey -noout -out "$CA/ca.key"
  chmod 400 "$CA/ca.key"
  openssl req -config "$CONFIG" -new -x509 -sha256 -days 3650 -extensions ca_ext \
    -subj "/O=simple-vault/CN=simple-vault local CA" \
    -key "$CA/ca.key" -out "$CA/ca.crt"
  echo "Создан локальный УЦ. Его публичный сертификат — $PUBLIC/ca.crt"
}

# 2. Создаём ключ nginx и заявку (CSR), затем подписываем её ключом УЦ.
issue_server_cert() {
  work=$(mktemp -d "$TLS/.issue.XXXXXX")
  trap 'rm -rf "$work"' EXIT HUP INT TERM

  openssl ecparam -name prime256v1 -genkey -noout -out "$work/server.key"
  openssl req -config "$CONFIG" -new -subj "/CN=$host" \
    -key "$work/server.key" -out "$work/server.csr"
  openssl_ca -notext -extensions server_ext \
    -in "$work/server.csr" -out "$work/server.crt"

  # Сохраняем предыдущий сертификат и передаём nginx готовую цепочку и ключ.
  if [ -f "$SERVER/server.crt" ]; then
    cp "$SERVER/server.crt" "$TLS/archive/$(server_serial).crt"
  fi
  cat "$CA/ca.crt" >> "$work/server.crt"
  chmod 444 "$work/server.crt" "$work/server.key"
  mv -f "$work/server.key" "$work/server.crt" "$SERVER/"
  echo "Выпущен сертификат nginx №$(server_serial) для $hosts"
}

# 3. nginx раздаёт готовый список по адресу /pki/ca.crl.
publish_crl() {
  openssl_ca -gencrl -out "$CA/ca.crl"
  chmod 444 "$CA/ca.crl"
  mv -f "$CA/ca.crl" "$PUBLIC/ca.crl"
  echo "Обновлён список отозванных сертификатов — $PUBLIC/ca.crl"
}

revoke_cert() {
  current=$(server_serial)
  case "$1" in
    current) serial=$current ;;
    *[!0-9a-fA-F]*) echo "Некорректный серийный номер." >&2; exit 1 ;;
    *) serial=$(printf '%s' "$1" | tr 'a-f' 'A-F') ;;
  esac

  # OpenSSL хранит каждый выданный сертификат в newcerts под его номером.
  openssl_ca -revoke "$CA/newcerts/$serial.pem" -crl_reason "${REASON:-keyCompromise}"
  echo "Отозван сертификат №$serial"
  publish_crl
  if [ "$serial" = "$current" ]; then
    issue_server_cert
    reload_nginx
  fi
}

show_status() {
  openssl x509 -in "$SERVER/server.crt" -noout -subject -serial -dates -ext subjectAltName
  openssl crl -in "$PUBLIC/ca.crl" -noout -lastupdate -nextupdate
  awk '$1 == "R" {print "Отозван сертификат №" $4}' "$CA/index.txt"
  openssl verify -crl_check -CAfile "$PUBLIC/ca.crt" -CRLfile "$PUBLIC/ca.crl" "$SERVER/server.crt"
}

server_serial() {
  openssl x509 -in "$SERVER/server.crt" -noout -serial | cut -d= -f2
}

# При ошибке показываем полный ответ OpenSSL.
openssl_ca() {
  if ! log=$(openssl ca -config "$CONFIG" -batch "$@" 2>&1); then
    echo "$log" >&2
    exit 1
  fi
}

reload_nginx() {
  if $COMPOSE ps --status running --services 2>/dev/null | grep -qx waf; then
    # В Colima содержимое файла меняется раньше, чем видимые nginx размер и время записи.
    sleep 2
    $COMPOSE exec -T waf nginx -t -q
    $COMPOSE exec -T waf nginx -s reload
    echo "nginx получил команду перечитать сертификат."
  else
    echo "При следующем запуске waf подхватит новый сертификат."
  fi
}

# Настройки для openssl.cnf. Переменные окружения имеют приоритет над .env.
from_env_file() {
  sed -n "s/^$1=//p" .env 2>/dev/null | tail -n 1 | tr -d "\"'"
}

hosts=${TLS_HOSTNAMES:-$(from_env_file TLS_HOSTNAMES)}
port=${HTTP_PORT:-$(from_env_file HTTP_PORT)}
hosts=${hosts:-localhost}
host=${hosts%%,*}

# Первый адрес идёт в имя сертификата и в ссылку на CRL.
crl_host=$host
case "$host" in *:*) crl_host="[$host]" ;; esac
if [ "${port:-80}" != 80 ]; then crl_host="$crl_host:$port"; fi

# Включаем в сертификат адреса браузера, контейнеров и дополнительные имена из .env.
TLS_SAN="DNS:localhost,DNS:waf,IP:127.0.0.1,IP:::1"
set -f  # Звёздочка в имени не должна превращаться в список файлов.
for name in $(printf '%s' "$hosts" | tr ',' ' '); do
  case "$name" in
    localhost|waf|127.0.0.1|::1) continue ;;
    *:*) type=IP ;;        # IPv6
    *[!0-9.]*) type=DNS ;;
    *) type=IP ;;          # IPv4
  esac
  TLS_SAN="$TLS_SAN,$type:$name"
done
export TLS_SAN TLS_CA_DIR="$CA" TLS_CRL_URL="http://$crl_host/pki/ca.crl"

case "${1:-}" in
  init)   init_tls ;;
  status) show_status ;;
  rotate) issue_server_cert; publish_crl; reload_nginx ;;
  revoke) revoke_cert "${2:-current}" ;;
  crl)    publish_crl; openssl crl -in "$PUBLIC/ca.crl" -noout -nextupdate ;;
  *) echo "Запустите sh scripts/tls.sh init|status|rotate|revoke [SERIAL]|crl" >&2; exit 2 ;;
esac
