# auth

Сервис учётных записей: регистрация, вход, выпуск JWT (RS256), роли и права (RBAC),
админский API управления пользователями, журнал событий безопасности и метрики Prometheus.
Реализует ФТ-1…ФТ-3 из `Сервис_передачи_секретов_продуктовое_описание_и_архитектура.pdf`.

## API

| Ручка | Тело | Успех | Ошибки |
|---|---|---|---|
| `POST /auth/register` | `{"email","password"}` | `201 {"user_id"}` | `400` невалидный JSON/email, пароль < 10 символов (или > 1024 байт); `409` email занят |
| `POST /auth/login` | `{"email","password"}` | `200 {"access_token","token_type":"Bearer","expires_in":900}` | `400` невалидный JSON; `401` одинаковый ответ на неверный email и неверный пароль; `403 account_disabled` — пароль верный, но учётная запись заблокирована |
| `GET /auth/me` | — | `200 {"user_id","email","role","permissions":[...],"disabled":false}` | `401`; `403 account_disabled` |

Ошибки: `{"error": "<код>", "message": "<описание>"}`.

### Роли и права (RBAC)

| Роль | Права |
|---|---|
| `admin` | `secrets:create`, `secrets:manage`, `secrets:read`, `users:manage`, `users:read` |
| `user` | `secrets:create`, `secrets:manage`, `secrets:read` |
| `reader` | `secrets:read` |
| `auditor` | `users:read` |

- Матрица задана в одном месте — `internal/models/role.go`; список ролей продублирован
  в CHECK `users_role_valid` миграции `0002_rbac.sql`, их совпадение проверяет тест.
- Самостоятельная регистрация всегда даёт роль `user`. Существующие до RBAC пользователи
  получили `user` при миграции.
- Роль и права попадают в JWT (`role`, `permissions`) — по ним gateway пускает к secrets.
  Токен без `role` gateway отклоняет.
- Защищённые ручки auth (`/auth/me`, `/auth/admin/*`) сами проверяют токен (RS256, подпись
  публичной половиной своего ключа, обязательные `exp`, `iss`, `aud`) и берут роль и флаг
  блокировки **из БД**, а не из токена: понижение роли и блокировка действуют в auth сразу.
  В уже выданном токене старая роль живёт до его истечения (≤ 15 минут).

### Админский API

Все ручки требуют `Authorization: Bearer <jwt>` (gateway проксирует заголовок как есть).
Нет/невалиден токен или пользователя больше нет — `401 {"error":"unauthorized"}` с
`WWW-Authenticate: Bearer`; пользователь заблокирован — `403 account_disabled`; у роли нет
права — `403 forbidden`.

| Ручка | Право | Тело | Успех | Ошибки |
|---|---|---|---|---|
| `GET /auth/admin/roles` | `users:read` | — | `200 [{"role","permissions"}]` | |
| `GET /auth/admin/users` | `users:read` | — | `200 [{"id","email","role","disabled","created_at"}]` по `created_at` | |
| `POST /auth/admin/users` | `users:manage` | `{"email","password","role"}` | `201 {"user_id"}` | `400` как у регистрации и `invalid_role`; `409 email_taken` |
| `PATCH /auth/admin/users/{id}` | `users:manage` | `{"role"?, "disabled"?}` (хотя бы одно) | `200` пользователь | `400 invalid_role` / `invalid_request`; `404 not_found`; `409 self_modification` |

Администратор не может сменить роль себе и заблокировать себя (`409 self_modification`) —
так нельзя случайно остаться без администратора. Повторить себе текущие значения можно.

### Первый администратор

Если задан `BOOTSTRAP_ADMIN_EMAIL`, при старте (после миграций) auth создаёт пользователя
с этим email и ролью `admin`, пароль — из файла `BOOTSTRAP_ADMIN_PASSWORD_FILE` (Docker
secret, ≥ 10 символов). Если пользователь уже есть, ничего не меняется: ни пароль, ни роль
(файл с паролем тогда даже не читается). Две реплики auth могут стартовать одновременно —
проигравшая получает `email_taken` и считает это успехом. Итог пишется в лог событием
`auth.bootstrap_admin` (`outcome`: `created`/`exists`), без пароля.
Swagger UI: `GET /auth/docs`, спецификация: `GET /auth/openapi.yaml`.
`GET /healthz` — проверка БД; вне префикса `/auth/`, поэтому через gateway недоступна.

## Архитектура

Структура повторяет `cyberlocator/dashboard-backend-demo`. В корне фичи `internal/auth` лежит
слой изоляции: только интерфейсы. Реализации разложены по подпакетам и зависят друг от друга
лишь через эти интерфейсы.

```
cmd/auth/main.go                 конфиг, логгер, БД, миграции, сигналы → server.Run / Stop
internal/
  auth/                          контракты (слой изоляции)
    delivery.go                    Handler: Register, Login, Health, Me, ListRoles, ListUsers,
                                     CreateUser, UpdateUser → http.HandlerFunc
    usecase.go                     UseCase: Register, Login, CheckHealth, Authenticate,
                                     ListUsers, CreateUser, UpdateUser, EnsureAdmin
    repository.go                  Repository: CreateUser, GetUserByEmail, GetUserByID,
                                     ListUsers, UpdateUser, CountUsers, Ping
    security.go                    PasswordHasher, TokenIssuer, TokenVerifier
    delivery/http/                 handler (NewHandler → auth.Handler), routes, middleware,
                                     проверка токена и прав (admin.go), Swagger
    usecase/                       authUC (NewAuthUC → auth.UseCase)
    repository/                    usersRepo на PostgreSQL (NewUsersRepo → auth.Repository)
    security/                      argon2id (NewArgon2idHasher), JWT RS256 (NewJWTIssuer,
                                     NewJWTVerifier)
  models/                        User, Email, роли и права (role.go), политика пароля,
                                   тела запросов и ответов
  audit/                         события безопасности (event, client_ip, request_id)
  metrics/                       метрики Prometheus (свой реестр, nil-safe методы)
  server_errors/                 все ошибки сервиса
  db/postgres/                   пул соединений к auth_db, миграции схемы
  server/                        сборка: security, repository → usecase → handler → http.Server
  utils/                         WriteJSONResponse, WriteJSONError
  config/                        env и файлы секретов
  archtest/                      тест правил зависимостей
```

- Конструкторы реализаций возвращают интерфейсы из `auth`, структуры не экспортируются.
- `delivery/http` знает только `auth.UseCase`, `usecase` знает `auth.Repository`,
  `auth.PasswordHasher`, `auth.TokenIssuer` и `auth.TokenVerifier`. Реализации друг друга
  не импортируют. Общие для слоёв `audit` и `metrics` внедряются через конструкторы;
  `nil` вместо логгера или метрик допустим (так устроены тесты).
- `repository` переводит ошибки pgx в `server_errors` (`23505` → `ErrEmailTaken`), так что
  SQL и драйвер не выходят за пределы слоя.
- Связывание выполняется только в `internal/server`.
- `internal/archtest` падает, если пакет импортирует то, что ему не положено. Например,
  `usecase` → `repository`, `delivery` → `usecase` или pgx в `usecase`.

## JWT

RS256, срок 15 минут, refresh-токенов нет. Claims:

```json
{"user_id": "<uuid>", "email": "anna@company.com", "role": "user",
 "permissions": ["secrets:create", "secrets:manage", "secrets:read"], "sub": "<uuid>",
 "iss": "auth", "aud": ["secrets"], "iat": 0, "nbf": 0, "exp": 0, "jti": "<uuid>"}
```

`permissions` отсортированы. Роль заблокированному пользователю не выдаётся: вход даёт `403`.

Gateway проверяет алгоритм RS256, подпись публичным ключом `jwt_public_key`,
обязательные `exp`, `iss == "auth"` и `aud`, содержащий `"secrets"`, а также
временные ограничения `iat`/`nbf`, если они переданы. Сервис secrets получает
проверенные `user_id` и `email` в заголовках `X-User-ID` и `X-User-Email` от gateway.

## Безопасность

- Пароли — argon2id (m=64 MiB, t=3, p=2, соль 16 байт), формат PHC; параметры берутся из
  хэша, так что их можно менять без миграции. Число одновременных вычислений ограничено
  числом CPU, чтобы поток логинов не съел память.
- Email нормализуется (trim + lower-case) — уникальность регистронезависимая, плюс
  уникальный индекс и CHECK в БД.
- Для несуществующего email логин всё равно считает argon2id по фиктивному хэшу:
  по времени ответа нельзя узнать, зарегистрирован ли адрес.
- Пароли, тела запросов и токены не логируются.
- Блокировка проверяется только после верного пароля: по ответу `403` нельзя узнать,
  что адрес зарегистрирован, не зная пароля.
- IP клиента берётся только из `X-Real-IP`, который ставит gateway (ровно одно значение,
  разбирается `net.ParseIP`, иначе пусто). auth доступен только из сети gateway.
- Секреты читаются только из файлов (`/run/secrets/*`), не из переменных окружения.
- Rate limit на `/auth/login` — задача gateway (см. спецификацию).

## Журнал событий безопасности

События пишутся тем же JSON-логгером (stdout), у каждого есть `event`, `client_ip` и
`request_id`; по полю `event` их отбирает мониторинг ИБ. Отказы — уровень `WARN`, остальное — `INFO`.

| `event` | Поля |
|---|---|
| `auth.login.succeeded` | `user_id`, `email`, `role` |
| `auth.login.failed` | `email` (как ввели: trim, lower-case, ≤ 254 символов), `reason`: `invalid_credentials` / `disabled` |
| `auth.register.succeeded` | `user_id`, `email` |
| `auth.admin.user_created` | `actor_id`, `user_id`, `email`, `role` |
| `auth.admin.user_updated` | `actor_id`, `user_id`, `role`, `disabled` (значения после изменения) |
| `auth.access.denied` | `actor_id` (если известен), `role`, `path`, `reason`: `unauthorized` / `forbidden` / `disabled`, `required_permission` |
| `auth.bootstrap_admin` | `email`, `outcome`: `created` / `exists` |

Лог каждого запроса (`"msg":"http request"`) тоже содержит `client_ip`.

## Метрики

Отдельный listener на `METRICS_ADDR` (по умолчанию `:9000`, пустое значение отключает)
отдаёт только `GET /metrics`. Порт не публикуется и не проксируется gateway — его читает
Prometheus внутри docker-сети. Кроме метрик Go-рантайма (`go_*`) и процесса (`process_*`):

| Метрика | Тип | Labels |
|---|---|---|
| `vault_auth_logins_total` | counter | `result`: `success` / `invalid_credentials` / `disabled` / `error` |
| `vault_auth_registrations_total` | counter | `result`: `success` / `invalid` / `email_taken` / `error` |
| `vault_auth_admin_actions_total` | counter | `action`: `create_user` / `update_user`; `result`: `success` / `denied` / `invalid` / `error` |
| `vault_auth_access_denied_total` | counter | `reason`: `unauthorized` / `forbidden` / `disabled` |
| `vault_auth_http_requests_total` | counter | `route` (шаблон ServeMux, напр. `PATCH /auth/admin/users/{id}`, иначе `other`), `method`, `code` |
| `vault_auth_http_request_duration_seconds` | histogram | `route` |
| `vault_auth_users` | gauge | `role`, `disabled` — обновляется из БД раз в 30 с фоновой горутиной, scrape в БД не ходит |

`denied` в `admin_actions` — отказ по правам (401/403) или попытка изменить себя (`409`).

## Конфигурация

| Переменная | По умолчанию |
|---|---|
| `HTTP_ADDR` | `:8000` |
| `LOG_LEVEL` | `info` |
| `DB_HOST` / `DB_PORT` | `postgres-auth` / `5432` |
| `DB_USER` / `DB_NAME` | `auth` / `auth_db` |
| `DB_SSLMODE` | `disable` (внутренняя сеть `auth-data`) |
| `DB_PASSWORD_FILE` | `/run/secrets/postgres_auth_password` |
| `JWT_PRIVATE_KEY_FILE` | `/run/secrets/jwt_private_key` (PEM, PKCS#1 или PKCS#8, RSA ≥ 2048) |
| `JWT_ISSUER` / `JWT_AUDIENCE` | `auth` / `secrets` |
| `METRICS_ADDR` | `:9000` (пустая строка отключает метрики) |
| `BOOTSTRAP_ADMIN_EMAIL` | пусто — администратор не создаётся |
| `BOOTSTRAP_ADMIN_PASSWORD_FILE` | `/run/secrets/admin_password` (читается, только если администратора ещё нет) |

Миграции встроены в бинарник и применяются при старте (идемпотентно, под advisory lock).

## Запуск

```bash
make secrets   # ./.secrets: jwt_private_key.pem, jwt_public_key.pem, postgres_auth_password, admin_password
make up        # auth + postgres-auth, auth на 127.0.0.1:8000, метрики на 127.0.0.1:9000 (только для разработки)
curl -s localhost:8000/auth/register -d '{"email":"anna@company.com","password":"0123456789"}'
curl -s localhost:8000/auth/login    -d '{"email":"anna@company.com","password":"0123456789"}'

# администратор admin@vault.local создаётся при старте, пароль — в .secrets/admin_password
TOKEN=$(curl -s localhost:8000/auth/login \
  -d "{\"email\":\"admin@vault.local\",\"password\":\"$(cat .secrets/admin_password)\"}" | jq -r .access_token)
curl -s localhost:8000/auth/me -H "Authorization: Bearer $TOKEN"
curl -s localhost:8000/auth/admin/users -H "Authorization: Bearer $TOKEN"
curl -s -X PATCH localhost:8000/auth/admin/users/<id> -H "Authorization: Bearer $TOKEN" -d '{"role":"reader"}'
curl -s localhost:9000/metrics | grep vault_auth_
make down
```

`docker-compose.yml` здесь — для автономной разработки. В общем стеке auth подключается
только к сетям `gw-auth` и `auth-data`, без публикации порта; `jwt_public_key.pem`
отдаётся gateway как Docker secret `jwt_public_key`.

## Тесты

```bash
make test
# интеграционный тест репозитория на реальном Postgres:
docker run --rm -d --name auth-it-pg -p 127.0.0.1:55432:5432 -e POSTGRES_PASSWORD=test postgres:17-alpine
AUTH_TEST_DB_HOST=127.0.0.1 AUTH_TEST_DB_PORT=55432 go test ./internal/auth/repository/...
```
