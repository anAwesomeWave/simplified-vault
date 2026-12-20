# Grafana

Provisioning Grafana для simple-vault: источник данных Prometheus и набор дашбордов, которые
загружаются при старте контейнера. Править дашборды через UI нельзя (`allowUiUpdates: false`),
изменения вносятся в JSON-файлы этого каталога.

## Структура

| Путь | Куда монтируется | Назначение |
|---|---|---|
| `provisioning/datasources/prometheus.yaml` | `/etc/grafana/provisioning/datasources/` | Prometheus `http://prometheus:9090`, uid `prometheus`, источник по умолчанию |
| `provisioning/dashboards/dashboards.yaml` | `/etc/grafana/provisioning/dashboards/` | Провайдер: JSON из `/var/lib/grafana/dashboards` в папку «simple-vault» |
| `dashboards/*.json` | `/var/lib/grafana/dashboards/` | Дашборды |

Все панели обращаются к источнику по uid `prometheus`. Метки `job` совпадают с заданиями
сбора в конфигурации Prometheus.

## Дашборды

| Файл | Название | Что показывает |
|---|---|---|
| `vault-overview.json` | simple-vault — приложение | Статус всех целей (`up`), RPS gateway по маршрутам, доля 4xx/5xx, задержки p50/p95/p99, отказы по причинам (ACL, RBAC, rate limit, unauthorized), ошибки upstream, входы и регистрации, действия администратора, пользователи по ролям, секреты (создание, открытие, решения, отзывы), outbox, hit ratio кэша Redis, письма и готовность consumer, RPS по репликам gateway/auth/secrets |
| `vault-infrastructure.json` | simple-vault — инфраструктура | CPU, память, диски, сеть и load average хоста (node_exporter); память, heap, горутины, CPU, GC и файловые дескрипторы Go-сервисов |
| `vault-edge.json` | simple-vault — WAF и балансировщик | nginx + ModSecurity: соединения и поток запросов; HAProxy: сессии и коды ответов frontends, активные серверы и состояние каждого сервера, RPS и время ответа backends, распределение запросов по серверам, ошибки соединений |
| `vault-data.json` | simple-vault — данные и очереди | PostgreSQL по узлам (доступность, роль, отставание реплики, соединения и лимит, TPS, размер БД); Redis (клиенты, память, команды, hit ratio, ключи); RabbitMQ (очереди `notification.events` и DLQ, consumers, публикация/доставка, память, соединения); Elasticsearch (состояние кластера, документы, JVM heap) |
| `vault-loadtest.json` | simple-vault — нагрузочное тестирование (k6) | VUs, RPS, задержки avg/p95/p99/max, доля ошибок, checks, итерации (переменная `testid`); распределение нагрузки по репликам gateway и backends HAProxy, CPU сервисов и TPS PostgreSQL во время теста |

Переменные: на дашборде приложения — экземпляры gateway/auth/secrets, на инфраструктурном — хост
и сервис, на дашборде данных — узел PostgreSQL, на дашборде k6 — `testid`.

## Замечания

- Блокировки WAF (403/429 от ModSecurity и limit_req) не видны в метриках nginx: stub_status не
  содержит HTTP-кодов. Их нужно смотреть в журналах nginx/ModSecurity в ELK. На дашборде
  «WAF и балансировщик» для сравнения выведены отказы ACL и rate limit самого gateway.
- `vault_auth_users` и `vault_secrets_outbox_pending` одинаковы на всех репликах (значение из БД),
  поэтому на панелях берётся `max`, а не `sum`.
- Метрики k6 появляются только во время и после запуска теста с выводом
  `experimental-prometheus-rw`; без теста дашборд k6 пустой.
