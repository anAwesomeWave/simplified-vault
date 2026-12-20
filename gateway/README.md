API gateway на Go для `simple-vault`: проверка JWT, RBAC, ACL по IP, проксирование,
ограничение частоты входа и метрики Prometheus. Баз данных у gateway нет.

| Маршрут | Поведение |
| --- | --- |
| `GET /`, `GET /assets/*` | Svelte-интерфейс, если задан `FRONTEND_DIR` (в Docker — `/frontend`) |
| `GET /secrets/{id}` с `Accept: text/html` | Интерфейс по ссылке из письма; запросы JSON проходят обычную JWT-проверку |
| `GET /health/live` | Проверка живости; ACL и журнал доступа к ней не применяются |
| `POST /auth/register` | Передача запроса в `AUTH_URL` без JWT |
| `POST /auth/login` | Передача в `AUTH_URL`, по умолчанию не более 5 запросов в минуту с IP клиента; затем 429 |
| `GET /auth/me` | Проверка JWT, передача в auth вместе с `Authorization` |
| `/auth/admin/*` | Проверка JWT и `ADMIN_ALLOW_CIDRS`; `GET` требует `users:read`, остальное — `users:manage` |
| Восемь операций `/secrets` | Проверка JWT и прав, передача в `SECRETS_URL` |
| Остальное | 404 |

Права для `/secrets`: `POST /secrets` — `secrets:create`; `GET /secrets`,
`/secrets/shared`, `/secrets/{id}` — `secrets:read`; `DELETE /secrets/{id}` и все
вложенные операции (история, решения по доступу, отзыв) — `secrets:manage`. Недостаток прав — 403 `forbidden`. Роли и их права
определяет auth (`admin`, `user`, `reader`, `auditor`) и передаёт в JWT (`role`,
`permissions`); auth дополнительно сверяет роль с БД на `/auth/me` и `/auth/admin/*`.

Gateway принимает `Authorization: Bearer <JWT>` с подписью RS256, действующим `exp`,
`iss == "auth"`, `aud`, содержащим `"secrets"`, ненулевым `user_id` (UUID), email
без отображаемого имени и непустой ролью. Проверяются `iat`/`nbf`, если они переданы.
Публичный RSA-ключ auth должен быть не короче 2048 бит. Gateway удаляет клиентские
`X-User-ID`, `X-User-Email`, `X-User-Role`, `X-Real-IP` и устанавливает их из проверенной
личности и IP клиента. Заголовок `Authorization` в secrets не передаётся.

IP клиента — адрес соединения. `X-Real-IP` учитывается, только если соединение пришло
из `TRUSTED_PROXY_CIDRS` (в общем стеке — подсеть HAProxy) и заголовок содержит ровно
один корректный адрес. `Forwarded` / `X-Forwarded-For` не используются.
Ошибки gateway имеют JSON-формат `{"error":"<код>","message":"<описание>"}`;
ошибки и успешные ответы upstream передаются клиенту.

| Переменная | Назначение |
| --- | --- |
| `TRUSTED_PROXY_CIDRS` | Прокси, которым разрешено передавать `X-Real-IP` |
| `ACL_ALLOW_CIDRS` | Если не пусто, обрабатываются запросы только с этих адресов |
| `ACL_DENY_CIDRS` | Запросы с этих адресов отклоняются (403 `ip_blocked`); имеет приоритет |
| `ADMIN_ALLOW_CIDRS` | Если не пусто, `/auth/admin/*` доступен только с этих адресов |
| `METRICS_ADDR` | Отдельный слушатель `GET /metrics`, по умолчанию `:9000` |

Списки — CIDR или адреса через запятую. Метрики: `vault_gateway_http_requests_total`,
`vault_gateway_http_request_duration_seconds`, `vault_gateway_denied_total{reason}`,
`vault_gateway_upstream_errors_total`. Каждый запрос пишется в журнал JSON-событием
`gateway.http.request` (метод, маршрут, статус, длительность, IP, пользователь, роль,
причина отказа).

Общий стек с реализованными auth, secrets и notification запускается из корня
репозитория: [инструкция](../README.md). Gateway передаёт регистрацию и вход
на настроенный `AUTH_URL`; auth подписывает JWT соответствующим приватным ключом.
Ключи gateway не генерирует. Ниже описан автономный запуск gateway для разработки.

Для Compose нужны Docker с Compose v2 и уже существующая сеть backend
(`simple-vault_default` создаётся стеком `secrets/docker-compose.yml`). Передайте публичный
ключ работающего auth, доступный для чтения UID 65532 внутри контейнера:

```sh
cd gateway
cp .env.example .env
mkdir -p .secrets
chmod 700 .secrets
cp /path/to/auth-public.pem .secrets/jwt_public_key
chmod 444 .secrets/jwt_public_key
make up
```

По умолчанию gateway доступен на `http://127.0.0.1:8080`; Compose запускает только его
и подключает к внешней сети. Настройте `.env`, если адреса upstream или сеть отличаются.
`AUTH_URL` и `SECRETS_URL` — HTTP(S) origin, без пути, query, fragment и credentials.
Публичный ключ подключается Docker secret из `JWT_PUBLIC_KEY_PATH`.

```sh
curl http://127.0.0.1:8080/secrets -H "Authorization: Bearer $TOKEN"
```

В рабочем развёртывании публикуется только gateway; доступ к secrets разрешён ему
по внутренней сети. Порт `127.0.0.1:8000` в текущем Compose secrets предназначен для
отладки и должен быть отключён при таком развёртывании.
В конфигурации secrets задайте `PUBLIC_BASE_URL` внешним адресом gateway
(например, `http://localhost:8080`), чтобы ссылки на созданные секреты вели через него.

Для прямого HTTPS задайте вместе `TLS_CERT_FILE` и `TLS_KEY_FILE` — пути к сертификату
и приватному ключу, подключённым в контейнер как Docker secrets. Файлы должны читаться
UID 65532. Публикуйте `443:8000` вместо локального отладочного порта. По умолчанию
Compose использует HTTP; сертификаты, TLS-ключи и nginx здесь не создаются.

`make build` собирает `bin/gateway`; `make run` запускает с окружением вызывающего;
`make check` проверяет форматирование, `go vet` и тесты с `-race`.
Сквозной тест с запущенным secrets: `TEST_SECRETS_URL=http://127.0.0.1:8000 go test -race -count=1 ./...`.
Он использует тестовый auth-upstream, проверяет все восемь операций secrets через JWT-gateway
и удаляет созданный секрет; без переменной окружения этот тест пропускается.
`make logs`, `make down`, `make config` — логи, остановка и проверка Compose.
Go требует версии 1.26+. При SIGINT/SIGTERM HTTP-запросам даётся до 15 секунд
на завершение; Compose ожидает контейнер до 20 секунд.

Swagger UI сервиса secrets описывает внутренние заголовки gateway → secrets,
а внешний клиент передаёт gateway только Bearer JWT.

Исходники интерфейса находятся в `frontend/`. Dockerfile собирает и проверяет
Svelte в отдельном этапе с Node.js, затем копирует только готовую статику в
финальный образ. В нём нет Node.js, npm и исходников интерфейса. Для локального
Go-запуска можно задать `FRONTEND_DIR` с путём к готовым статическим файлам;
без этой переменной gateway работает только как API.
