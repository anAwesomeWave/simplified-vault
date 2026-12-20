#!/usr/bin/env python3
"""Проверка RBAC simple-vault (make rbac-check).

Выполняется в контейнере tools (сеть loadtest: на неё не действует лимит WAF,
а ADMIN_ALLOW_CIDRS разрешает частные сети). Администратор создаёт пользователей
с ролями user, reader и auditor, после чего проверяется матрица прав:

  роль      secrets:create  secrets:read  secrets:manage  users:read  users:manage
  admin           +              +              +             +            +
  user            +              +              +             -            -
  reader          -              +              -             -            -
  auditor         -              -              -             +            -

а также блокировка учётной записи, запрет администратору менять свою роль и
вступление новой роли в силу после повторного входа.
"""
import json
import os
from pathlib import Path
import ssl
import sys
import time
import urllib.error
import urllib.request
import uuid

BASE = os.getenv("CHECK_BASE_URL", "https://localhost").rstrip("/")
TLS = ssl.create_default_context(cafile=os.getenv("TLS_CA_FILE", "/ca.crt"))
ADMIN_EMAIL = os.getenv("ADMIN_EMAIL", "admin@vault.local")
ADMIN_PASSWORD = Path(os.getenv("ADMIN_PASSWORD_FILE", "/run/secrets/admin_password")).read_text().strip()
PASSWORD = "rbac-check-password-123"
failures = 0


def call(method, path, token=None, body=None):
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        response = urllib.request.urlopen(request, context=TLS, timeout=15)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        raw = response.read()
        try:
            return response.status, json.loads(raw) if raw else None, response.headers
        except ValueError:
            return response.status, None, response.headers


def expect(what, status, want, payload=None, error=None):
    global failures
    ok = status == want and (error is None or (payload or {}).get("error") == error)
    suffix = f" ({(payload or {}).get('error')})" if status >= 400 else ""
    print(("  OK   " if ok else "  FAIL ") + f"{what}: {status}{suffix}", flush=True)
    if not ok:
        failures += 1
    return payload


def login(email, password=PASSWORD, want=200, error=None):
    # Вход ограничен 5 попытками в минуту с IP на каждой реплике gateway.
    for _ in range(4):
        status, payload, headers = call("POST", "/auth/login", body={"email": email, "password": password})
        if status != 429:
            break
        time.sleep(int(headers.get("Retry-After", "15")))
    expect(f"вход {email}", status, want, payload, error)
    return (payload or {}).get("access_token")


def main():
    suffix = uuid.uuid4().hex[:8]
    print(f"RBAC: {BASE}")

    print("1. Администратор")
    admin = login(ADMIN_EMAIL, ADMIN_PASSWORD)
    if not admin:
        sys.exit("Не удалось войти администратором: проверьте ADMIN_EMAIL и .secrets/admin_password")
    status, me, _ = call("GET", "/auth/me", admin)
    expect("GET /auth/me -> роль admin", status, 200)
    if (me or {}).get("role") != "admin":
        expect("роль администратора", 0, 200)
    status, roles, _ = call("GET", "/auth/admin/roles", admin)
    expect("матрица ролей", status, 200)
    for item in roles or []:
        print(f"         {item['role']:8} {', '.join(item['permissions'])}")

    users = {}
    for role in ("user", "reader", "auditor"):
        email = f"rbac-{role}-{suffix}@example.test"
        status, payload, _ = call("POST", "/auth/admin/users", admin, {"email": email, "password": PASSWORD, "role": role})
        expect(f"создание пользователя с ролью {role}", status, 201, payload)
        users[role] = {"email": email, "id": (payload or {}).get("user_id")}
    status, payload, _ = call("POST", "/auth/admin/users", admin, {"email": f"rbac-bad-{suffix}@example.test", "password": PASSWORD, "role": "root"})
    expect("неизвестная роль отклонена", status, 400, payload, "invalid_role")
    status, payload, _ = call("PATCH", f"/auth/admin/users/{me['user_id']}", admin, {"role": "reader"})
    expect("администратор не может понизить сам себя", status, 409, payload, "self_modification")

    tokens = {role: login(info["email"]) for role, info in users.items()}

    print("2. Роль user: создаёт и управляет своими секретами, без администрирования")
    status, secret, _ = call("POST", "/secrets", tokens["user"], {"title": "rbac", "text": "rbac-check", "ttl_seconds": 600})
    expect("POST /secrets", status, 201, secret)
    secret_id = (secret or {}).get("id")
    status, _, _ = call("GET", f"/secrets/{secret_id}/requests", tokens["user"])
    expect("история своего секрета", status, 200)
    status, payload, _ = call("GET", "/auth/admin/users", tokens["user"])
    expect("список пользователей запрещён", status, 403, payload, "forbidden")

    print("3. Роль reader: только чтение")
    status, payload, _ = call("POST", "/secrets", tokens["reader"], {"title": "x", "text": "y", "ttl_seconds": 600})
    expect("создание секрета запрещено", status, 403, payload, "forbidden")
    status, _, _ = call("GET", "/secrets/shared", tokens["reader"])
    expect("список доступных секретов", status, 200)
    status, _, _ = call("GET", f"/secrets/{secret_id}", tokens["reader"])
    expect("запрос доступа к чужому секрету (ждёт одобрения автора)", status, 202)
    status, payload, _ = call("DELETE", f"/secrets/{secret_id}", tokens["reader"])
    expect("удаление запрещено", status, 403, payload, "forbidden")

    status, _, _ = call("DELETE", f"/secrets/{secret_id}", tokens["user"])
    expect("владелец (user) удаляет свой секрет", status, 204)

    print("4. Роль auditor: только просмотр пользователей")
    status, _, _ = call("GET", "/auth/admin/users", tokens["auditor"])
    expect("список пользователей", status, 200)
    status, payload, _ = call("PATCH", f"/auth/admin/users/{users['reader']['id']}", tokens["auditor"], {"disabled": True})
    expect("изменение пользователя запрещено", status, 403, payload, "forbidden")
    status, payload, _ = call("GET", "/secrets/shared", tokens["auditor"])
    expect("секреты недоступны", status, 403, payload, "forbidden")

    print("5. Блокировка и смена роли")
    status, _, _ = call("PATCH", f"/auth/admin/users/{users['reader']['id']}", admin, {"disabled": True})
    expect("администратор блокирует reader", status, 200)
    login(users["reader"]["email"], want=403, error="account_disabled")
    status, _, _ = call("PATCH", f"/auth/admin/users/{users['reader']['id']}", admin, {"disabled": False})
    expect("разблокировка", status, 200)
    status, _, _ = call("PATCH", f"/auth/admin/users/{users['user']['id']}", admin, {"role": "reader"})
    expect("user понижен до reader", status, 200)
    demoted = login(users["user"]["email"])
    status, payload, _ = call("POST", "/secrets", demoted, {"title": "x", "text": "y", "ttl_seconds": 600})
    expect("после повторного входа создание секрета запрещено", status, 403, payload, "forbidden")

    print("6. Без токена")
    status, payload, _ = call("GET", "/auth/admin/users")
    expect("админ-API без токена", status, 401, payload, "unauthorized")

    print()
    if failures:
        print(f"Не пройдено проверок: {failures}")
        sys.exit(1)
    print("Все проверки RBAC пройдены.")


if __name__ == "__main__":
    main()
