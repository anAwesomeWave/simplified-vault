# Мониторинг ИБ: ELK + ElastAlert2 (задание 10)

Выбран стек ELK: Elasticsearch, Logstash и Kibana. Уведомления отправляет ElastAlert2.
Вся настройка хранится файлами в [deploy/elk/](../deploy/elk/) и не требует лицензии.

```mermaid
flowchart LR
    C[stdout всех контейнеров<br/>драйвер json-file] --> FB[Filebeat]
    FB -->|beats :5044| LS[Logstash<br/>разбор и классификация]
    LS --> ES[(Elasticsearch<br/>vault-logs-YYYY.MM.DD)]
    ES --> KB[Kibana<br/>https://127.0.0.1:5601]
    ES --> EA[ElastAlert2] -->|SMTP| MP[Mailpit<br/>soc@vault.local]
```

## 1. Запуск и настройка

ELK входит в общий стек: `make up` поднимает Elasticsearch 8.17 (single-node), Logstash,
Kibana, Filebeat и ElastAlert2. Затем [scripts/kibana_setup.sh](../scripts/kibana_setup.sh)
создаёт представление данных `vault-logs-*` и сохранённые поиски:

| Сохранённый поиск | Запрос KQL |
| --- | --- |
| ИБ: все события безопасности | `tags:security` |
| ИБ: блокировки WAF | `service:waf and (tags:waf_block or tags:waf_audit)` |
| ИБ: неудачные входы | `event_name:"auth.login.failed"` |
| ИБ: отказы ACL и RBAC | `service:gateway and app.deny_reason:*` |
| Сбои: ответы 5xx и отказы backend | `http_status >= 500 or tags:backend_down` |

**Безопасность самого ELK.** Elasticsearch и Logstash работают только во внутренней сети
`logging`, наружу не опубликованы. Kibana доступна на `127.0.0.1` через WAF по TLS.
Встроенная аутентификация Elasticsearch выключена, чтобы стенд запускался одной командой.
Для промышленной среды её нужно включить (`xpack.security.enabled=true`, пароли
`elastic` и `kibana_system`, TLS между узлами).

**Ресурсы.** Elasticsearch с heap 1 ГБ и Logstash с heap 512 МБ. Весь стек занимает около
3 ГБ RAM.

## 2. Экспорт журналов всех компонентов

Все компоненты пишут журнал в stdout. [Filebeat](../deploy/elk/filebeat/filebeat.yml) читает
файлы журналов Docker на хосте (`/var/lib/docker/containers`), получает имена сервисов
через сокет Docker (только чтение) и отправляет в Logstash только контейнеры проекта
`simple-vault-stack`. Журналы самого ELK не собираются.

| Компонент | Формат | Что важно для ИБ |
| --- | --- | --- |
| waf (nginx) | JSON-журнал доступа | IP клиента, метод, путь, код (403/429 — блокировки), User-Agent |
| waf (ModSecurity) | JSON-аудит | сработавшие правила (`modsec.messages`: id, сообщение, данные) |
| haproxy | JSON + текстовые события | backend и сервер, время, код завершения; `Server ... is DOWN` |
| gateway | JSON (slog) | каждый запрос: маршрут, код, IP, `user_id`, роль, `deny_reason` (ACL, RBAC, rate limit) |
| auth | JSON (slog) | `auth.login.succeeded` и `auth.login.failed` (IP, email, причина), действия администраторов, `auth.access.denied` |
| secrets | JSON (slog) | каждый запрос: маршрут, код, `user_id`, IP (без текстов и названий секретов) |
| notification | JSON (slog) | обработка событий, ошибки SMTP |
| PostgreSQL, Redis, RabbitMQ, Mailpit, Prometheus, Grafana, экспортёры | текст | ошибки аутентификации в БД, отказы узлов кластера, перезапуски |

[Pipeline Logstash](../deploy/elk/logstash/pipeline/vault.conf) разбирает каждую запись
и сводит её к общим полям:

- `service`;
- `app.*` — разобранный JSON;
- `client_ip`;
- `http_status`;
- `event_name`;
- `modsec.*`.

Затем Logstash ставит метки:

- `security` — события безопасности;
- `waf_block` — ответы WAF 403, 405, 429;
- `waf_audit` — записи аудита ModSecurity;
- `access_denied` — отказы ACL и RBAC в gateway;
- `backend_down` — HAProxy вывел сервер из балансировки.

Заголовки и тела запросов из аудита ModSecurity удаляются: в них токены и пароли.
Приложения никогда не пишут в журнал пароли, токены и тексты секретов.

Проверка: в Kibana (Discover → `simple-vault: журналы`) за последние 15 минут видны
записи сервисов `waf`, `haproxy`, `gateway`, `auth`, `secrets`, `notification`,
`postgres-*`, `rabbitmq-*`.

## 3. Уведомления

Правила лежат в [deploy/elk/elastalert/rules/](../deploy/elk/elastalert/rules/).
ElastAlert проверяет Elasticsearch каждые 30 секунд и отправляет письмо на
`soc@vault.local`. Письма видны в Mailpit: https://127.0.0.1:8025.

| Тип | Правило | Условие | Тема письма |
| --- | --- | --- | --- |
| **Алерт (сбой)** | [alert-5xx.yaml](../deploy/elk/elastalert/rules/alert-5xx.yaml) | ≥ 5 ответов 5xx на WAF за 1 минуту | `[ALERT] simple-vault: сбой — ...` |
| Алерт (сбой) | [alert-backend-down.yaml](../deploy/elk/elastalert/rules/alert-backend-down.yaml) | HAProxy вывел сервер из балансировки | `[ALERT] simple-vault: HAProxy вывел сервер ...` |
| **Предупреждение (нештатная ситуация)** | [warning-bruteforce.yaml](../deploy/elk/elastalert/rules/warning-bruteforce.yaml) | ≥ 5 неудачных входов с одного IP за 5 минут | `[WARNING] simple-vault: подбор пароля с адреса ...` |
| Предупреждение | [warning-waf-attacks.yaml](../deploy/elk/elastalert/rules/warning-waf-attacks.yaml) | ≥ 10 блокировок WAF с одного IP за 5 минут | `[WARNING] simple-vault: WAF блокирует ...` |

Повтор одного и того же уведомления подавляется (`realert`): алерт о 5xx приходит не чаще раза
в 5 минут, предупреждение о подборе пароля — не чаще раза в 10 минут для одного IP.

### Проверка

```sh
make demo-bruteforce   # 6 неверных паролей -> письмо [WARNING] за 1-2 минуты
make demo-outage       # остановка всех реплик auth -> 503 при входе ->
                       # письма [ALERT] о выводе серверов и о 5xx; auth запускается обратно
make waf-check         # блокировки WAF -> письмо [WARNING] о WAF
```

[scripts/siem_demo.py](../scripts/siem_demo.py) создаёт ситуацию, ждёт письмо в Mailpit
и печатает его тему. Путь события можно проверить по шагам:

1. запись видна в `make logs SERVICE=auth`;
2. запись видна в Kibana (поиск «ИБ: неудачные входы»);
3. срабатывание правила видно в `make logs SERVICE=elastalert` (`Ran ... rule ... matches`);
4. письмо видно в Mailpit.

Порядок реагирования указан в тексте писем. Подбор пароля: проверить адрес в Kibana и при
необходимости добавить его в `ACL_DENY_CIDRS`. Сбой: `make ps`, дашборд «WAF и балансировщик»,
журнал HAProxy.
