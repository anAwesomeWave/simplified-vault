# Балансировка нагрузки и нагрузочное тестирование (задание 6)

## Схема

```mermaid
flowchart LR
    Client[Клиент] -->|HTTPS :443| WAF[waf<br/>nginx + ModSecurity]
    K6[k6<br/>сеть loadtest] -->|HTTPS| WAF
    WAF -->|HTTP :8080| HAP[haproxy]
    HAP -->|roundrobin| G1[gateway 1] & G2[gateway 2] & G3[gateway 3]
    G1 & G2 & G3 -->|:8081| HAP2[haproxy<br/>auth_internal]
    G1 & G2 & G3 -->|:8082| HAP3[haproxy<br/>secrets_internal]
    HAP2 -->|leastconn| A1[auth 1] & A2[auth 2]
    HAP3 -->|roundrobin| S1[secrets 1] & S2[secrets 2]
```

На схеме `haproxy` — один контейнер с тремя фронтендами. Сколько реплик запускать, задаёт
`deploy.replicas` в [docker-compose.yml](../docker-compose.yml): gateway — 3, auth — 2,
secrets — 2. Реплики не хранят состояния: сессия — это JWT, данные лежат в PostgreSQL,
Redis и RabbitMQ. Поэтому запрос может попасть на любую реплику.

## HAProxy

Конфигурация — [deploy/haproxy/haproxy.cfg](../deploy/haproxy/haproxy.cfg).

| Фронтенд | Кто обращается | Backend | Алгоритм | Проверка состояния |
| --- | --- | --- | --- | --- |
| `app` :8080 | только WAF (10.77.1.0/24) | `gateways` | `roundrobin` | `GET /health/live` |
| `auth_internal` :8081 | только gateway (10.77.2.0/24) | `auth` | `leastconn` | `GET /healthz` (с проверкой БД) |
| `secrets_internal` :8082 | только gateway | `secrets` | `roundrobin` | `GET /health/live` |
| `stats` :8404 | Prometheus, WAF | — | — | `/metrics`, `/stats` |

- **Поиск реплик.** Реплики находятся через Docker DNS (`server-template` + `resolvers docker`).
  После `docker compose up -d --scale gateway=5` HAProxy подхватывает новые адреса без
  перезапуска. Число слотов в `server-template` должно быть не меньше числа реплик.
- **Вывод из балансировки.** Проверка идёт каждые 2 с. После 3 неудач подряд сервер
  выводится из балансировки, после 2 успехов возвращается. Запрос, не дошедший до сервера,
  повторяется на другом (`retries 2`, `option redispatch`).
- **Почему leastconn для auth.** Вход дорогой (argon2id, около 100 мс CPU), поэтому
  запрос отправляется на реплику с меньшим числом активных соединений.
- **Адрес клиента.** WAF передаёт его в `X-Real-IP`, HAProxy делает его адресом источника
  (`set-src`), пишет в журнал и передаёт gateway. Gateway доверяет `X-Real-IP` только
  из подсети HAProxy (`TRUSTED_PROXY_CIDRS`). По этому адресу работают ACL и лимит входа.
- **Статистика.** Страница — https://127.0.0.1:8404/stats. Метрики попадают в Prometheus,
  дашборд — «simple-vault — WAF и балансировщик».

Демонстрация отказа реплики:

```sh
docker compose ps gateway                      # три реплики
docker compose stop simple-vault-stack-gateway-2
# https://127.0.0.1:8404/stats — gateway2 DOWN, запросы идут на две оставшиеся
docker compose start simple-vault-stack-gateway-2
```

Лимит входа (5 попыток в минуту с IP) хранится в памяти каждой реплики gateway.
С тремя репликами за минуту возможно до 15 попыток. Общий для всех реплик лимит
держит WAF: не больше 10 запросов к API в минуту с IP.

## Нагрузочное тестирование

Инструмент — [k6](https://k6.io), сценарий — [loadtest/k6.js](../loadtest/k6.js).
k6 запускается в контейнере в сети `loadtest` и идёт по полному пути: TLS, WAF, HAProxy,
gateway, auth/secrets, PostgreSQL, Redis, RabbitMQ. Для этой сети в WAF отключён только
лимит частоты ([deploy/waf/conf/rate-limit-exempt.inc](../deploy/waf/conf/rate-limit-exempt.inc)):
без исключения стенд упёрся бы в 10 запросов в минуту. Правила OWASP CRS при этом
проверяют весь трафик k6.

**Подготовка (`setup`).** Регистрируются 3 пользователя, каждый входит один раз. Токен
живёт 15 минут, дольше теста, поэтому лимит входа тест не задевает.

**Итерация виртуального пользователя (VU).** Одна итерация — это 7 запросов:

1. страница интерфейса;
2. список своих секретов;
3. создание секрета;
4. чтение секрета;
5. список «доступные мне»;
6. история секрета;
7. удаление секрета.

Затем пауза 0,5–1,5 с.

**Профили нагрузки:**

| Профиль | Нагрузка | Длительность |
| --- | --- | --- |
| `smoke` | 2 VU | 30 с |
| `load` (по умолчанию) | 20 VU 2,5 мин, затем пик 50 VU 1,5 мин | 4,5 мин |
| `stress` | ступени 50 → 100 → 150 VU | 4 мин |

**Критерии успеха (thresholds):**

- ошибок меньше 1 %;
- p95 < 500 мс и p99 < 1500 мс для всех запросов;
- p95 создания секрета < 800 мс;
- успешных проверок больше 99 %.

```sh
make up
make loadtest-smoke                    # проверка сценария
make loadtest                          # основной профиль
make loadtest LOADTEST_PROFILE=stress  # поиск предела
```

Итог k6 печатается в консоль. JSON-сводка сохраняется в `loadtest/results/summary-<профиль>.json`.
Во время теста k6 отправляет метрики в Prometheus (remote write). На дашборде Grafana
«simple-vault — нагрузочное тестирование (k6)» рядом показаны:

- RPS и задержки k6;
- распределение запросов по репликам gateway, auth и secrets;
- доли backend HAProxy;
- загрузка CPU и TPS PostgreSQL.

### Результаты

Заполняется после прогона на стенде (`make loadtest`). Значения берутся из итога k6
и дашборда «нагрузочное тестирование».

| Показатель | Значение |
| --- | --- |
| Стенд (CPU / RAM) | |
| Профиль, пик VU | load, 50 |
| Всего запросов / RPS (среднее, пик) | |
| http_req_duration p95 / p99 | |
| create_secret p95 | |
| http_req_failed | |
| Доли реплик gateway (из Grafana) | ≈ 33 % / 33 % / 33 % |
| Доли реплик secrets / auth | |
| Узкое место (CPU, PostgreSQL, ...) | |

Чтобы проверить отказоустойчивость под нагрузкой, во время `make loadtest` остановите одну
реплику gateway или secrets (`docker compose stop <контейнер>`). В итоге k6 доля ошибок должна
остаться в пределах threshold. Ошибиться могут только запросы, которые выполнялись на
реплике в момент остановки: следующие HAProxy уже отправляет на живые реплики.
