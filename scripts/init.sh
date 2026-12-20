#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
umask 077
mkdir -p .secrets
chmod 700 .secrets

private=.secrets/jwt_private_key.pem
public=.secrets/jwt_public_key.pem
if [ ! -f "$private" ]; then
  if [ -f "$public" ]; then
    echo 'Restore jwt_private_key.pem: an existing public key will not be replaced.' >&2
    exit 1
  fi
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$private" 2>/dev/null
fi
derived=$(mktemp .secrets/public.XXXXXX)
trap 'rm -f "$derived"' EXIT HUP INT TERM
openssl pkey -in "$private" -pubout -out "$derived"
if [ -f "$public" ]; then
  actual=$(openssl pkey -pubin -in "$public" -pubout)
  expected=$(cat "$derived")
  if [ "$actual" != "$expected" ]; then
    echo 'JWT private and public keys do not match; existing files were preserved.' >&2
    exit 1
  fi
else
  cp "$derived" "$public"
fi

if [ ! -f .secrets/master_key ]; then
  openssl rand -out .secrets/master_key 32
fi
if [ "$(wc -c < .secrets/master_key | tr -d ' ')" != 32 ]; then
  echo 'master_key must contain exactly 32 raw bytes.' >&2
  exit 1
fi
for name in postgres_auth_password postgres_secrets_password rabbitmq_password rabbitmq_erlang_cookie admin_password grafana_admin_password; do
  if [ ! -f ".secrets/$name" ]; then
    openssl rand -hex 32 > ".secrets/$name"
  fi
  if [ ! -s ".secrets/$name" ]; then
    echo "$name must not be empty." >&2
    exit 1
  fi
done

# Compose bind-mounts secret files as-is; applications run as UID 65532.
# The containing host directory remains private (0700).
chmod 444 "$private" "$public" .secrets/master_key \
  .secrets/postgres_auth_password .secrets/postgres_secrets_password \
  .secrets/rabbitmq_password .secrets/rabbitmq_erlang_cookie \
  .secrets/admin_password .secrets/grafana_admin_password
if [ ! -f .env ]; then
  cp .env.example .env
fi

# Локальный УЦ и сертификат TLS для WAF (весь входящий трафик идёт по HTTPS).
sh scripts/tls.sh init

if grep -q '^PUBLIC_BASE_URL=http://' .env; then
  echo 'Внимание: в .env PUBLIC_BASE_URL начинается с http://. Стек принимает только HTTPS:' >&2
  echo '  задайте PUBLIC_BASE_URL=https://localhost (см. .env.example), иначе ссылки в письмах' >&2
  echo '  будут вести на переадресацию с HTTP.' >&2
fi
