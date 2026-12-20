#!/usr/bin/env python3
"""Демонстрация уведомлений мониторинга ИБ (ELK + ElastAlert2).

  python3 scripts/siem_demo.py bruteforce  ПРЕДУПРЕЖДЕНИЕ: 6 неудачных входов с одного IP
  python3 scripts/siem_demo.py outage      АЛЕРТ: остановка всех реплик auth -> 5xx и
                                           вывод серверов из балансировки HAProxy

Скрипт создаёт ситуацию, ждёт письмо ElastAlert в Mailpit (soc@vault.local) и
печатает его тему. Путь события: журнал контейнера -> Filebeat -> Logstash ->
Elasticsearch -> правило ElastAlert (deploy/elk/elastalert/rules) -> SMTP Mailpit.
"""
import json
import os
from pathlib import Path
import shlex
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = shlex.split(os.getenv("COMPOSE", "docker compose"))


def settings():
    values = {}
    if (ROOT / ".env").exists():
        for line in (ROOT / ".env").read_text().splitlines():
            if line.strip() and not line.lstrip().startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip().strip("\"'")
    return values


ENV = settings()
HTTPS_PORT = ENV.get("HTTPS_PORT", "443")
BASE = "https://localhost" + ("" if HTTPS_PORT == "443" else ":" + HTTPS_PORT)
MAILPIT = "https://127.0.0.1:" + ENV.get("MAILPIT_PORT", "8025")
TLS = ssl.create_default_context(cafile=str(ROOT / ".secrets/tls/public/ca.crt"))


def call(method, url, body=None):
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method=method)
    try:
        response = urllib.request.urlopen(request, context=TLS, timeout=15)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        raw = response.read()
        try:
            return response.status, json.loads(raw) if raw else None
        except ValueError:
            return response.status, None


def compose(*args):
    print("$ " + " ".join(COMPOSE + list(args)), flush=True)
    subprocess.run(COMPOSE + list(args), cwd=ROOT, check=True)


def wait_mail(prefix, since, timeout=240):
    print(f"Ждём письмо «{prefix}…» в Mailpit (до {timeout} с): Filebeat -> Logstash -> ES -> ElastAlert", flush=True)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status, body = call("GET", MAILPIT + "/api/v1/search?query=" + urllib.parse.quote(f'subject:"{prefix}"'))
        for message in (body or {}).get("messages", []):
            created = message.get("Created", "")
            if created >= since:
                print(f"  Получено письмо: {message['Subject']}")
                print(f"  Mailpit: {MAILPIT}")
                return True
        time.sleep(10)
    print("  Письмо не пришло. Проверьте: make logs SERVICE=elastalert; в Kibana — индекс vault-logs-*.")
    return False


def bruteforce():
    since = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())
    email = f"victim-{uuid.uuid4().hex[:6]}@example.test"
    print(f"6 попыток входа с неверным паролем для {email}")
    for attempt in range(6):
        status, body = call("POST", BASE + "/auth/login", {"email": email, "password": f"wrong-password-{attempt}"})
        print(f"  попытка {attempt + 1}: {status} {(body or {}).get('error')}")
        time.sleep(1)
    return wait_mail("[WARNING] simple-vault: подбор пароля", since)


def outage():
    since = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())
    try:
        compose("stop", "auth")
        time.sleep(8)  # HAProxy выводит серверы после 3 неудачных проверок (2 с).
        print("Запросы входа при остановленном auth:")
        for attempt in range(6):
            status, _ = call("POST", BASE + "/auth/login", {"email": "nobody@example.test", "password": "irrelevant-password"})
            print(f"  попытка {attempt + 1}: {status}")
            time.sleep(1)
        ok_down = wait_mail("[ALERT] simple-vault: HAProxy", since)
        ok_5xx = wait_mail("[ALERT] simple-vault: сбой", since)
    finally:
        compose("start", "auth")
    return ok_down and ok_5xx


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode not in ("bruteforce", "outage"):
        sys.exit(__doc__)
    sys.exit(0 if (bruteforce() if mode == "bruteforce" else outage()) else 1)
