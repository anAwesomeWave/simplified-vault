#!/usr/bin/env python3
"""Процедура проверки TLS и правил WAF simple-vault (make waf-check).

Запускается с хоста: адрес клиента — шлюз Docker-сети edge (10.77.0.1), на него
действует лимит WAF. Проверки:
  1. TLS: HTTP переадресует на HTTPS, сертификат проверяется по локальному УЦ,
     есть HSTS, TLS 1.1 и ниже не принимаются, CRL опубликован.
  2. Правило «сканеры»: User-Agent sqlmap/nikto/nuclei -> 403 waf_blocked.
  3. Правило «служебные пути»: /.env, /.git/config, /backup.sql -> 403.
  4. OWASP CRS: инъекции и PUT -> 403, TRACE -> 405, PATCH и DELETE доходят до gateway.
  5. Тюнинг CRS: SQL и HTML в тексте секрета не блокируются WAF (дальше — 401 gateway).
  6. Лимит: не более 10 запросов к API в минуту — 11-й получает 429.
Проверка 6 расходует минутный лимит этого адреса: повторный запуск — через минуту.
"""
import json
import os
from pathlib import Path
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]


def settings():
    values = {}
    if (ROOT / ".env").exists():
        for line in (ROOT / ".env").read_text().splitlines():
            if line.strip() and not line.lstrip().startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip().strip("\"'")
    return values


ENV = settings()
HTTPS_PORT = os.getenv("HTTPS_PORT", ENV.get("HTTPS_PORT", "443"))
HTTP_PORT = os.getenv("HTTP_PORT", ENV.get("HTTP_PORT", "80"))
BASE = os.getenv("CHECK_BASE_URL", "https://localhost" + ("" if HTTPS_PORT == "443" else ":" + HTTPS_PORT))
HTTP_BASE = "http://localhost" + ("" if HTTP_PORT == "80" else ":" + HTTP_PORT)
CA = os.getenv("TLS_CA_FILE", str(ROOT / ".secrets/tls/public/ca.crt"))
TLS = ssl.create_default_context(cafile=CA)
failures = 0


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


OPENER = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=TLS))


def call(method, url, headers=None, body=None):
    request = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        response = OPENER.open(request, timeout=10)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        raw = response.read()
        try:
            payload = json.loads(raw) if raw else None
        except ValueError:
            payload = None
        return response.status, response.headers, payload


def result(ok, text):
    global failures
    print(("  OK   " if ok else "  FAIL ") + text, flush=True)
    if not ok:
        failures += 1


def blocked(status, payload, code=403, kind="waf_blocked"):
    return status == code and (payload or {}).get("error") == kind


def main():
    print(f"WAF и TLS: {BASE}")

    print("1. TLS")
    status, headers, _ = call("GET", HTTP_BASE + "/secrets")
    result(status == 301 and headers.get("Location", "").startswith("https://"), f"HTTP -> HTTPS: {status} {headers.get('Location')}")
    status, headers, _ = call("GET", BASE + "/")
    result(status == 200, f"сертификат проверен по локальному УЦ, страница: {status}")
    result("max-age=" in headers.get("Strict-Transport-Security", ""), "заголовок HSTS: " + str(headers.get("Strict-Transport-Security")))
    legacy = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    legacy.load_verify_locations(CA)
    try:
        legacy.minimum_version = ssl.TLSVersion.TLSv1
        legacy.maximum_version = ssl.TLSVersion.TLSv1_1
        host, port = "localhost", int(HTTPS_PORT)
        with socket.create_connection((host, port), timeout=5) as raw_socket:
            with legacy.wrap_socket(raw_socket, server_hostname=host):
                result(False, "TLS 1.1 принят сервером")
    except (ssl.SSLError, ValueError, OSError) as error:
        result(True, f"TLS 1.0/1.1 отклонён ({type(error).__name__})")
    status, headers, _ = call("GET", HTTP_BASE + "/pki/ca.crl")
    result(status == 200, f"CRL опубликован по HTTP: {status}")

    print("2. Правило WAF: сканеры уязвимостей по User-Agent")
    for agent in ("sqlmap/1.8", "Mozilla/5.00 (Nikto/2.5.0)", "Nuclei", "Nmap"):
        status, _, payload = call("GET", BASE + "/", {"User-Agent": agent})
        result(blocked(status, payload), f"{agent[:30]!r}: {status}")
    status, _, _ = call("GET", BASE + "/", {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0"})
    result(status == 200, f"обычный браузер пропускается: {status}")

    print("3. Правило WAF: служебные и чувствительные пути")
    for path in ("/.env", "/.git/config", "/backup.sql", "/backup.BAK", "/wp-admin/", "/server-status", "/metrics"):
        status, _, payload = call("GET", BASE + path)
        result(blocked(status, payload), f"{path}: {status}")
    status, _, _ = call("GET", BASE + "/metrics-help")
    result(status == 404, f"похожее имя пути доходит до gateway: {status}")

    print("4. OWASP CRS: инъекции и методы")
    for name, query in (("SQL-инъекция", "?id=1%27%20OR%20%271%27%3D%271"), ("XSS", "?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"),
                        ("обход каталога", "?file=..%2F..%2F..%2Fetc%2Fpasswd")):
        status, _, payload = call("GET", BASE + "/" + query)
        result(blocked(status, payload), f"{name}: {status}")
    status, _, payload = call("PUT", BASE + "/")
    result(blocked(status, payload), f"метод PUT: {status}")
    status, _, _ = call("TRACE", BASE + "/")
    result(status == 405, f"метод TRACE: {status}")
    for method in ("PATCH", "DELETE"):
        status, _, payload = call(method, BASE + "/")
        result(status == 404 and (payload or {}).get("error") == "not_found", f"{method} / дошёл до gateway: {status}")

    print("5. Тюнинг CRS: текст секрета с SQL и HTML не блокируется WAF")
    body = json.dumps({"title": "SQL", "text": "SELECT * FROM users WHERE id = '1' OR '1'='1'; <script>alert(1)</script>", "ttl_seconds": 60}).encode()
    status, _, payload = call("POST", BASE + "/secrets", {"Content-Type": "application/json"}, body)
    result(status == 401 and (payload or {}).get("error") == "unauthorized", f"запрос дошёл до gateway (401 без токена): {status}")

    print("6. Правило WAF: не более 10 запросов к API в минуту с одного IP")
    statuses = []
    for _ in range(12):
        status, headers, payload = call("GET", BASE + "/secrets/shared")
        statuses.append(status)
        if status == 429:
            result((payload or {}).get("error") == "rate_limited" and headers.get("Retry-After"), "ответ 429 в формате API с Retry-After")
            break
    passed = 1 + statuses.count(401)  # +1 — запрос из проверки 5
    result(429 in statuses and passed <= 10, f"пропущено {passed} запросов к API, затем 429 (коды: {statuses})")
    status, _, _ = call("GET", BASE + "/")
    result(status == 200, f"страница интерфейса без лимита: {status}")

    print()
    if failures:
        print(f"Не пройдено проверок: {failures}")
        sys.exit(1)
    print("Все проверки WAF и TLS пройдены. Блокировки видны в Kibana: service:waf and tags:waf_block")


if __name__ == "__main__":
    main()
