# Технический мониторинг: Prometheus + Grafana (задание 9)

| Интерфейс | Адрес | Доступ |
| --- | --- | --- |
| Grafana | https://127.0.0.1:3000 | `admin` / пароль из `.secrets/grafana_admin_password` |
| Prometheus | https://127.0.0.1:9090 | цели — Status → Targets, правила — Alerts |
| Статистика HAProxy | https://127.0.0.1:8404/stats | |

Все три интерфейса проходят через WAF по TLS и опубликованы только на loopback.
Конфигурация:

- [deploy/prometheus/prometheus.yml](../deploy/prometheus/prometheus.yml) — цели;
- [deploy/prometheus/rules/alerts.yml](../deploy/prometheus/rules/alerts.yml) — правила;
- [deploy/grafana/](../deploy/grafana/) — источник данных и дашборды, подключаются автоматически.

## 1. Встроенные метрики всех систем

| Job | Система | Откуда метрики |
| --- | --- | --- |
| `node` | Linux-хост: CPU, память, диски, сеть, load | `node-exporter` (`/proc`, `/sys`, корень хоста только на чтение) |
| `postgres` | `postgres-auth`, `postgres-secrets`, `postgres-secrets-replica` | `postgres-exporter-*`: соединения, TPS, размер БД, репликация (метка `node`) |
| `redis` | кэш secrets | `redis-exporter`: клиенты, память, ops/s, hit ratio |
| `rabbitmq` | 3 узла кластера | встроенный плагин `rabbitmq_prometheus` (:15692), метрики по очередям включены |
| `haproxy` | балансировщик | встроенный экспортёр HAProxy (`/metrics` на :8404): RPS по backend, живые серверы, время ответа |
| `nginx` | WAF | `nginx-exporter` (stub_status): соединения, запросы |
| `elasticsearch` | хранилище журналов | `elasticsearch-exporter`: здоровье кластера, документы, heap |
| `prometheus`, `grafana` | сам мониторинг | собственные `/metrics` |
| `gateway`, `auth`, `secrets`, `notification` | приложения | `/metrics` на отдельном порту :9000, плюс стандартные `go_*` и `process_*` |

Реплики gateway, auth и secrets Prometheus находит через Docker DNS (`dns_sd_configs`),
поэтому каждая реплика — отдельный `instance`. На дашбордах видно, как HAProxy
распределяет нагрузку.

**Сеть.** Prometheus подключён к каждому сегменту с целями: `mon-gateway`, `mon-auth`,
`mon-secrets`, `mon-lb`, `mon-mq` и т.д. Экспортёры баз данных и Redis подключены к сегменту
своей системы и к сети `monitoring`. Новых путей между самими сервисами не появляется:
auth по-прежнему не видит secrets, notification — PostgreSQL.

**Доступ к PostgreSQL.** Экспортёры подключаются учётными записями приложений
(`auth`, `secrets`): пароли читаются из тех же Docker secrets. В промышленной среде
стоит завести отдельную роль с правами `pg_monitor`.

## 2. Метрики приложения

Метрики пишутся библиотекой `prometheus/client_golang` и отдаются на отдельном
порту :9000. Наружу он не опубликован, через gateway не проксируется: правило WAF
100200 дополнительно закрывает `/metrics`.

| Сервис | Метрика | Смысл |
| --- | --- | --- |
| gateway | `vault_gateway_http_requests_total{route,method,code}` | запросы по маршрутам и кодам |
| gateway | `vault_gateway_http_request_duration_seconds{route}` | гистограмма задержки (p50/p95/p99) |
| gateway | `vault_gateway_denied_total{reason}` | отказы: `acl`, `admin_acl`, `unauthorized`, `forbidden` (RBAC), `rate_limited` |
| gateway | `vault_gateway_upstream_errors_total{upstream,kind}` | недоступность или таймаут auth и secrets |
| auth | `vault_auth_logins_total{result}` | входы: `success`, `invalid_credentials`, `disabled`, `error` |
| auth | `vault_auth_registrations_total{result}`, `vault_auth_admin_actions_total{action,result}` | регистрации, действия администраторов |
| auth | `vault_auth_access_denied_total{reason}` | отказы API администрирования |
| auth | `vault_auth_users{role,disabled}` | пользователи по ролям (из БД раз в 30 с) |
| secrets | `vault_secrets_created_total`, `vault_secrets_open_total{result}` | созданные и открытые секреты (`granted`, `pending`, `forbidden`, `not_found`) |
| secrets | `vault_secrets_access_decisions_total{decision}`, `vault_secrets_revocations_total{kind}` | решения владельцев, отзывы |
| secrets | `vault_secrets_outbox_pending` | очередь неотправленных событий (раз в 15 с) |
| secrets | `vault_secrets_cache_requests_total{result}` | попадания и промахи кэша Redis |
| secrets | `vault_secrets_http_requests_total`, `..._duration_seconds` | запросы по маршрутам |
| notification | `vault_notification_events_total{type,result}`, `vault_notification_emails_total{result}` | события и письма (`sent`, `retry`, `failed`) |
| notification | `vault_notification_consumer_ready` | consumer подключён к RabbitMQ |

Метка `route` — шаблон маршрута (например, `GET /secrets/{id}`), а не путь запроса. Число
рядов ограничено, идентификаторы секретов в метки не попадают.

Проверка без Grafana:

```sh
docker compose exec prometheus wget -qO- 'http://127.0.0.1:9090/api/v1/query?query=sum by (job) (up)'
docker compose exec prometheus wget -qO- 'http://127.0.0.1:9090/api/v1/query?query=vault_auth_logins_total'
```

## Дашборды Grafana

| Дашборд | Что показывает |
| --- | --- |
| simple-vault — приложение | статус целей; RPS, ошибки и задержки по маршрутам; отказы ACL и RBAC; входы; секреты; outbox; кэш; письма; RPS по репликам |
| simple-vault — инфраструктура | CPU, память, диск, сеть хоста; память, горутины и GC Go-сервисов |
| simple-vault — WAF и балансировщик | соединения nginx; RPS и живые серверы backend HAProxy, время ответа, коды |
| simple-vault — данные и очереди | PostgreSQL (TPS, соединения, репликация), Redis, RabbitMQ (глубина очередей, DLQ), Elasticsearch |
| simple-vault — нагрузочное тестирование (k6) | VU, RPS, p95/p99, ошибки k6 и распределение нагрузки по репликам |

## Правила Prometheus

[alerts.yml](../deploy/prometheus/rules/alerts.yml):

| Правило | Условие |
| --- | --- |
| `TargetDown` | цель недоступна 1 мин |
| `BackendWithoutServers` | в backend HAProxy нет живых серверов |
| `BackendDegraded` | осталась одна реплика |
| `GatewayHighErrorRate` | больше 5 % ответов gateway — 5xx |
| `LoginFailuresSpike` | больше 20 неудачных входов за 5 мин |
| `OutboxBacklog` | события не уходят в RabbitMQ |
| `PostgresReplicaLag` | отставание реплики больше 30 с |

Состояние правил — в Prometheus, вкладка Alerts. Уведомления по журналам ИБ отправляет
ElastAlert ([siem.md](siem.md)).
