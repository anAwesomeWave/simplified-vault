# WAF (задание 8)

## Где стоит WAF

WAF — первый узел на пути любого внешнего запроса (сервис `waf` в
[docker-compose.yml](../docker-compose.yml)): nginx + ModSecurity v3 + OWASP Core Rule Set 4
(образ `owasp/modsecurity-crs`, LTS-ветка 4.25). WAF завершает TLS, проверяет запрос и
передаёт его в HAProxy. HAProxy принимает трафик приложения только из подсети WAF, поэтому
обойти WAF нельзя.

| Файл | Что в нём |
| --- | --- |
| [deploy/waf/nginx.conf.template](../deploy/waf/nginx.conf.template) | серверы, TLS, лимит частоты, JSON-ответы WAF, журнал доступа |
| [deploy/waf/conf/modsec-vault.conf](../deploy/waf/conf/modsec-vault.conf) | блокировки по User-Agent и пути, исключения CRS для полей JSON |
| [deploy/waf/conf/rate-limit-exempt.inc](../deploy/waf/conf/rate-limit-exempt.inc) | адреса без лимита частоты (нагрузочный стенд) |

- **Режим CRS.** Блокирующий режим (`MODSEC_RULE_ENGINE=On`), paranoia level 1, порог
  аномалий входящего запроса — 5: одно критическое совпадение блокирует запрос.
- **Тела ответов.** Не проверяются: в них тексты секретов, правила утечки данных дали бы
  ложные срабатывания.
- **Ответы WAF.** Отдаются в формате API: `403 {"error":"waf_blocked"}` и
  `429 {"error":"rate_limited"}` с `Retry-After`.
- **Журналы.** Журнал аудита ModSecurity (JSON) и журнал доступа nginx (JSON) пишутся
  в stdout и попадают в ELK.

## Лимит nginx для API

Реализовано модулем `limit_req` nginx в составе WAF:

```nginx
limit_req_zone $api_rate_limit_key zone=api_per_ip:10m rate=10r/m;
location /auth/  { limit_req zone=api_per_ip burst=9 nodelay; ... }
location /secrets { limit_req zone=api_per_ip burst=9 nodelay; ... }
```

- **Расчёт.** При свободном лимите `burst=9 nodelay` пропускает 10 запросов сразу.
  Следующий немедленный запрос получает `429`. Каждые 6 секунд можно выполнить ещё один запрос.
- **Ключ.** Адрес клиента (`$binary_remote_addr`). Лимит общий для всех реплик gateway:
  WAF один.
- **Область действия.** Все запросы к API (`/auth/*`, `/secrets*`). Страница и статика
  интерфейса под лимит не попадают: иначе открыть интерфейс можно было бы раз в минуту.
  Остальные правила WAF к ним применяются.
- **Исключения.** Подсеть нагрузочного стенда `10.77.3.0/24`
  ([rate-limit-exempt.inc](../deploy/waf/conf/rate-limit-exempt.inc)): без неё нельзя
  измерить производительность. После правки файла — `make waf-reload`.

Это правило дополняет лимит входа в gateway (5 попыток в минуту с IP на реплику)
и защищает от перебора паролей, перебора идентификаторов секретов и простого DoS.

## Два правила блокировки ModSecurity

Оба правила срабатывают до отправки запроса в HAProxy. При совпадении WAF
возвращает `403 waf_blocked` и записывает событие в журнал аудита.

1. **User-Agent (100100).** Оператор `@pm` ищет в заголовке `sqlmap`, `nikto`,
   `nmap` или `nuclei` без учёта регистра.
2. **Путь (100200).** Правило проверяет имена сегментов пути (`.env`, `.git`, `.ssh`,
   `metrics`, `debug`, `wp-admin`, `server-status`) и расширения файлов
   (`.bak`, `.sql`, `.dump`, `.pem`, `.key`). Например, `/metrics` блокируется,
   а `/metrics-help` проходит эту проверку.

## Настройки OWASP CRS

CRS проверяет запросы на признаки SQL-инъекций, XSS, обхода каталогов и других атак.
Штатное правило `911100` берёт разрешённые методы из `ALLOWED_METHODS` в Compose.
Разрешены GET, HEAD, POST, PATCH, DELETE и OPTIONS. CRS блокирует PUT с кодом `403`.
NGINX отклоняет TRACE с кодом `405`.

Чтобы можно было хранить произвольный текст, для `/secrets` исключены поля
`json.text` и `json.title` (100300). На `/auth/login`, `/auth/register` и
`/auth/admin/users` исключено поле `json.password` (100301).
Остальные поля, путь и заголовки проверяются как обычно.

После изменения файлов в `deploy/waf/conf/` выполните `make waf-reload`.
После изменения переменных Compose или шаблона nginx пересоздайте контейнер
командой `docker compose up -d --no-deps --force-recreate waf`.

## Процедура проверки правил

Автоматически: `make waf-check` ([scripts/waf_check.py](../scripts/waf_check.py)).
Запускается с хоста. Проверка лимита расходует минутную квоту адреса, поэтому повторный
запуск — через минуту.

| № | Действие | Ожидаемый результат |
| --- | --- | --- |
| 1 | 12 запросов `GET /secrets/shared` подряд с одного адреса | первые запросы до 10-го — `401` от gateway (нет токена), затем `429 rate_limited` с `Retry-After` |
| 1а | через 6 с ещё один запрос | снова `401`: лимит восстанавливается по одному запросу в 6 с |
| 1б | `GET /` сразу после 429 | `200`: интерфейс под лимит не попадает |
| 2 | `curl --cacert .secrets/tls/public/ca.crt -A 'sqlmap/1.8' https://localhost/` | `403 waf_blocked` |
| 2а | тот же запрос с User-Agent браузера | `200` |
| 3 | `curl --cacert ... https://localhost/.env` (и `/.git/config`, `/backup.sql`) | `403 waf_blocked` |
| 4 | `GET /?id=1' OR '1'='1`, `GET /?q=<script>alert(1)</script>` | `403 waf_blocked` (CRS 942xxx, 941xxx) |
| 5 | `POST /secrets` с SQL и `<script>` в тексте, без токена | `401` от gateway: WAF не блокирует данные пользователя |
| 6 | `PUT /`, `TRACE /` | `403 waf_blocked` для PUT, `405` для TRACE |
| 7 | `PATCH /`, `DELETE /` | `404 not_found` от gateway, поскольку для этих методов у корневого пути нет обработчика |

Каждая блокировка видна в трёх местах:

1. в журнале WAF: `make logs SERVICE=waf` — запись аудита ModSecurity с `ruleId` и
   `message` или строка `limiting requests` для лимита;
2. в Kibana: сохранённый поиск «ИБ: блокировки WAF», поле `modsec.messages`;
3. в предупреждении ElastAlert «WAF блокирует запросы с одного IP», если с адреса
   пришло 10 и больше блокировок за 5 минут.

Если правило мешает легитимному запросу, найдите в журнале аудита `ruleId` и добавьте точечное
исключение в `modsec-vault.conf` (`ctl:ruleRemoveTargetById` для конкретного поля и пути),
затем `make waf-reload`. Выключать правило целиком не следует.
