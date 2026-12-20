Сервис передачи секретов: регистрация и вход, текстовые секреты с TTL,
одобрение доступа автором и уведомления по email. Общий стек запускается
из корня репозитория через [docker-compose.yml](docker-compose.yml).

```mermaid
flowchart LR
    Client[Клиент] -->|HTTPS| WAF[waf<br/>nginx + ModSecurity + CRS]
    WAF -->|HTTP| LB[haproxy]
    LB -->|roundrobin| Gateway[gateway x3]
    Gateway -->|через haproxy| Auth[auth x2]
    Gateway -->|через haproxy, JWT → доверенные заголовки| Secrets[secrets x2]
    Auth --> AuthDB[(PostgreSQL auth_db)]
    Secrets --> SecretsDB[(PostgreSQL secrets_db<br/>primary + standby)]
    Secrets --> Redis[(Redis)]
    Secrets -->|app.events| RabbitMQ[RabbitMQ<br/>кластер из 3 узлов]
    RabbitMQ -->|notification.events| Notification[notification]
    Notification -->|SMTP| Mailpit[Mailpit]
    Prometheus[Prometheus + Grafana] -.->|метрики| Gateway & Auth & Secrets & LB & WAF
    Filebeat[Filebeat → Logstash → Elasticsearch → Kibana<br/>ElastAlert2] -.->|журналы| WAF & LB & Gateway & Auth & Secrets
```

| Компонент | Ответственность |
| --- | --- |
| `waf` | Единственная точка входа: TLS, ModSecurity + OWASP CRS, лимит 10 запросов к API в минуту с IP, HTTPS-доступ к служебным интерфейсам |
| `haproxy` | Балансировка: 3 реплики gateway, 2 auth, 2 secrets; проверки состояния |
| `gateway` | Проверка RS256 JWT, RBAC по правам из токена, ACL по IP, лимит входа, маршрутизация; раздаёт Svelte-интерфейс |
| `auth` | Регистрация, argon2id, роли и права, API администрирования, JWT на 15 минут |
| `secrets` | AES-256-GCM, TTL, запросы доступа, аудит, Redis и outbox |
| `notification` | Чтение RabbitMQ и отправка писем через Mailpit |
| Prometheus, Grafana, экспортёры | Технический мониторинг всех систем и метрики приложений |
| Elasticsearch, Logstash, Kibana, Filebeat, ElastAlert2 | Мониторинг ИБ: журналы всех компонентов, алерты и предупреждения |

Документация по заданиям:

| Задание | Документ | Проверка |
| --- | --- | --- |
| 6. Балансировка и нагрузочное тестирование | [docs/load-balancing.md](docs/load-balancing.md) | `make loadtest` |
| 7. RBAC, ACL, TLS, отзыв и замена сертификатов | [docs/security.md](docs/security.md) | `make rbac-check`, `make acl-check`, `make tls-status` |
| 8. WAF | [docs/waf.md](docs/waf.md) | `make waf-check` |
| 9. Prometheus + Grafana | [docs/monitoring.md](docs/monitoring.md) | Grafana, Prometheus → Targets |
| 10. Мониторинг ИБ (ELK) | [docs/siem.md](docs/siem.md) | `make demo-bruteforce`, `make demo-outage` |
| Надёжность | [docs/reliability.md](docs/reliability.md) | `make demo-db-failover` и др. |

## Запуск

Для запуска нужны Docker с Compose v2, Make, OpenSSL и Python 3; свободно около 6 ГБ RAM.

```sh
make up
make ps
```

`make up` выполняет шаги по порядку:

1. создаёт недостающие ключи и пароли, локальный удостоверяющий центр и
   TLS-сертификат (`.secrets/tls/`);
2. собирает четыре приложения;
3. ждёт готовности всех контейнеров (первый запуск — несколько минут, дольше всех
   стартует Elasticsearch);
4. настраивает Kibana.

Миграции обеих PostgreSQL применяют сами приложения при старте.

Чтобы браузер доверял сертификату, импортируйте `.secrets/tls/public/ca.crt` в доверенные
корневые сертификаты. Для curl используйте `--cacert .secrets/tls/public/ca.crt`.

| Адрес | Что |
| --- | --- |
| https://localhost | интерфейс и API (HTTP на порту 80 переадресует на HTTPS) |
| https://127.0.0.1:8025 | Mailpit: письма пользователям и уведомления ElastAlert |
| https://127.0.0.1:3000 | Grafana (`admin` / `.secrets/grafana_admin_password`) |
| https://127.0.0.1:5601 | Kibana |
| https://127.0.0.1:9090 | Prometheus |
| https://127.0.0.1:8404/stats | статистика HAProxy |

Первый администратор — `admin@vault.local` (`ADMIN_EMAIL` в `.env`), пароль хранится в
`.secrets/admin_password`. Каждый новый пользователь регистрируется с ролью `user`. Роли
меняет администратор в разделе «Пользователи».

### Интерфейс

На https://localhost открывается интерфейс на Svelte:

- регистрация и вход;
- создание и чтение секретов;
- управление доступом и история просмотров;
- раздел «Пользователи» для ролей с правом `users:read`.

Под формами показывается последний ответ API со статусом HTTP. Чтобы проверить обмен
секретами между двумя пользователями, откройте второе приватное окно браузера. Ссылки из
писем открывают этот же интерфейс.

JWT хранится в текущей вкладке до истечения сессии. Пароли и тексты секретов в хранилище
браузера не записываются.

Исходники интерфейса — [`gateway/frontend`](gateway/frontend). Svelte собирается и проверяется
внутри Docker при сборке gateway, поэтому Node.js и npm на хосте не нужны. Применить только
изменения интерфейса и gateway: `docker compose up -d --build --no-deps gateway`.

### Настройки и секреты

Несекретные параметры находятся в `.env` (шаблон — `.env.example`):

- порты;
- `PUBLIC_BASE_URL` — от него строятся ссылки в секретах и письмах;
- имена в сертификате (`TLS_HOSTNAMES`);
- адрес администратора;
- списки ACL.

Если порты 80/443 заняты, задайте `HTTP_PORT`, `HTTPS_PORT` и
`PUBLIC_BASE_URL=https://localhost:<порт>`.

Если `.env` создан до перехода на HTTPS, замените в нём `PUBLIC_BASE_URL` на
`https://localhost`.

Ключи и пароли находятся в `.secrets/`. Каталог исключён из Git, имеет права 0700, а файлы
подключаются как Docker secrets: каждый процесс получает только нужные ему секреты.

- auth получает приватный RSA-ключ и пароль первого администратора;
- gateway — публичный ключ той же пары;
- secrets — мастер-ключ AES;
- WAF — только TLS-ключ сервера, ключ УЦ никуда не монтируется.

`make init` сохраняет существующие файлы и проверяет, что JWT-ключи соответствуют друг другу.

Общий Compose использует отдельный проект `simple-vault-stack`. `make down` сохраняет
все volumes и `.secrets/`. После создания БД или RabbitMQ простая замена файла пароля
не меняет пароль в хранилище. Мастер-ключ нужен для расшифровки уже сохранённых секретов.

## Сетевая сегментация

Наружу опубликован только WAF: HTTP и HTTPS на всех интерфейсах, служебные интерфейсы
только на `127.0.0.1`. Остальные сети объявлены `internal`. Подсети `10.77.x.0/24`
фиксированы там, где на них опираются ACL. Если они пересекаются с сетями хоста,
поменяйте их в `docker-compose.yml`, `deploy/haproxy/haproxy.cfg`,
`deploy/waf/conf/rate-limit-exempt.inc` и `deploy/waf/nginx.conf.template` (stub_status).

| Сеть | Участники |
| --- | --- |
| `edge` (10.77.0.0/24) | waf; опубликованы порты |
| `waf-lb` (10.77.1.0/24) | waf, haproxy |
| `lb-gw` (10.77.2.0/24) | haproxy, gateway x3 |
| `lb-auth` / `lb-secrets` | haproxy и реплики auth / secrets |
| `auth-data` | auth, postgres-auth, postgres-exporter-auth |
| `secrets-db` | secrets, postgres-secrets, postgres-secrets-replica, их экспортёры |
| `secrets-cache` | secrets, redis, redis-exporter |
| `events-publish` / `events-consume` | secrets / notification и rabbitmq-1..3 |
| `mail` | notification, elastalert, mailpit |
| `ui-mail`, `ui-grafana`, `ui-kibana`, `ui-prometheus` | waf и соответствующий интерфейс |
| `mon-gateway`, `mon-auth`, `mon-secrets`, `mon-notification`, `mon-lb`, `mon-mq` | prometheus и цель сбора метрик |
| `mon-waf` (10.77.9.0/24) | waf, nginx-exporter |
| `monitoring` | prometheus, grafana, экспортёры |
| `logging` | elasticsearch, logstash, kibana, filebeat, elastalert, elasticsearch-exporter |
| `loadtest` (10.77.3.0/24) | waf, prometheus, k6 и контейнер проверок `tools` |

У notification нет общей сети с secrets, а у Redis — с PostgreSQL. Prometheus подключён
к каждому сегменту с целями, но сами сервисы через него друг друга не видят.

Доверенные заголовки создают только доверенные узлы:

- `X-Real-IP` перезаписывает WAF, а gateway принимает его только от HAProxy;
- `X-User-ID` и `X-User-Email` создаёт gateway после проверки JWT;
- HAProxy пускает к auth и secrets только подсеть gateway.

Внутри одной сети доступ остаётся двусторонним на все слушающие порты.

Очередью `notification.events`, её bindings и DLQ владеет notification.
Secrets публикует в `app.events` с подтверждениями; пока очереди нет, событие
остаётся в outbox. Временная недоступность SMTP не подтверждает сообщение раньше
отправки письма. Текста секрета в событиях и письмах нет.

## Команды

| Команда | Действие |
| --- | --- |
| `make up` | Инициализация, сборка и запуск всего стека |
| `make down` | Остановка с сохранением данных |
| `make ps` | Контейнеры и healthchecks |
| `make logs SERVICE=notification` | Логи выбранного сервиса; без SERVICE — всех |
| `make config` | Проверка Compose |
| `make test` | Go vet и тесты с race detector во всех четырёх модулях |
| `make smoke` | Регистрация → вход → секрет → одобрение/отзыв → письма Mailpit |
| `make loadtest` / `make loadtest-smoke` | Нагрузочное тестирование k6 (профиль `LOADTEST_PROFILE=smoke\|load\|stress`) |
| `make rbac-check` | Проверка матрицы ролей и прав через API |
| `make acl-check` | Проверка ACL: запрещённый адрес получает 403 |
| `make waf-check` | Проверка TLS и правил WAF |
| `make waf-reload` | Применение изменений WAF и сертификатов без простоя |
| `make tls-status` / `tls-rotate` / `tls-revoke` / `tls-crl` | Сертификаты: состояние, плановая замена, отзыв, перевыпуск CRL |
| `make demo-bruteforce` / `make demo-outage` | Предупреждение и алерт мониторинга ИБ (письма в Mailpit) |
| `make kibana-setup` | Представление данных и сохранённые поиски Kibana |
| `make db-status` | Роли узлов secrets_db и отставание реплики |
| `make db-promote` / `make db-rejoin` | Переключение secrets_db на standby / возврат старого primary репликой |
| `make backup` / `make restore FILE=...` | Проверенные копии обеих баз / восстановление |
| `make demo-db-failover` / `demo-mq-failover` / `demo-backup` | Демонстрации надёжности |

Для `make test` нужен Go 1.26+. Smoke, проверка RBAC и k6 работают в контейнерах в сети
`loadtest`, к которой не применяется лимит WAF. `make waf-check`, `make demo-*` и
скрипты надёжности запускаются на хосте и требуют только Python 3 без дополнительных
пакетов.

Smoke использует настоящие auth и notification, не очищает общую очередь
и Mailpit и удаляет свой секрет. Уникальные тестовые аккаунты остаются в auth_db.
Повторять smoke следует с интервалом не меньше минуты из-за лимита входа по IP.

Низкоуровневый destructive integration-тест consumer notification не запускается общим
`make test`: он предназначен для отдельного брокера.

## Надёжность

`secrets_db` работает парой primary + hot standby на потоковой репликации;
secrets знает оба узла и сам находит тот, что принимает запись. Переключение
ручное (`make db-promote`) и изолирует старый primary, чтобы не было двух мастеров.
RabbitMQ — кластер из трёх узлов с quorum-очередями: отказ любого узла, включая
лидера очереди, не останавливает доставку. `make backup` делает полные копии обеих
баз с проверочным восстановлением. Схема, демонстрация, SLO, MTBF, MTTR, RTO и RPO
с обоснованием — в [docs/reliability.md](docs/reliability.md). Скрипты демонстраций
работают с хоста; если они упираются в лимит WAF (429), повторите через минуту.

Стек с кластером использует новые volumes (`secrets-replica-data`,
`rabbitmq-1..3-data`). Данные прежнего одиночного `rabbitmq-data` не переносятся;
неотправленные события остаются в outbox secrets. Если в старом брокере уже была
classic-очередь `notification.events`, удалите её — тип очереди при повторном
объявлении не меняется.

Контракты и локальная разработка описаны в README соответствующих сервисов:
[gateway](gateway/README.md), [auth](auth/README.md), [secrets](secrets/README.md),
[notification](notification/README.md).
