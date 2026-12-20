#!/bin/sh
# Создаёт в Kibana представление данных vault-logs-* и сохранённые поиски
# для расследования событий ИБ. Идемпотентно; вызывается из make up.
set -eu
cd "$(dirname "$0")/.."
COMPOSE=${COMPOSE:-docker compose}

kibana() {
  # $1 — метод, $2 — путь API, $3 — тело JSON.
  $COMPOSE exec -T kibana curl -fsS -o /dev/null -X "$1" "http://127.0.0.1:5601$2" \
    -H 'kbn-xsrf: simple-vault' -H 'Content-Type: application/json' -d "$3"
}

kibana POST /api/data_views/data_view '{"override":true,"data_view":{"id":"vault-logs","title":"vault-logs-*","name":"simple-vault: журналы","timeFieldName":"@timestamp"}}'

search() {
  # $1 — id, $2 — заголовок, $3 — запрос KQL, $4 — столбцы JSON
  query=$(printf '%s' "$3" | sed 's/"/\\\\\\"/g')
  kibana POST "/api/saved_objects/search/$1?overwrite=true" "{\"attributes\":{\"title\":\"$2\",\"columns\":$4,\"sort\":[[\"@timestamp\",\"desc\"]],\"kibanaSavedObjectMeta\":{\"searchSourceJSON\":\"{\\\"query\\\":{\\\"query\\\":\\\"$query\\\",\\\"language\\\":\\\"kuery\\\"},\\\"filter\\\":[],\\\"indexRefName\\\":\\\"kibanaSavedObjectMeta.searchSourceJSON.index\\\"}\"}},\"references\":[{\"name\":\"kibanaSavedObjectMeta.searchSourceJSON.index\",\"type\":\"index-pattern\",\"id\":\"vault-logs\"}]}"
}

search vault-security "ИБ: все события безопасности" 'tags:security' '["service","event_name","client_ip","http_status","app.deny_reason","app.msg"]'
search vault-waf "ИБ: блокировки WAF" 'service:waf and (tags:waf_block or tags:waf_audit)' '["client_ip","app.method","app.uri","http_status","modsec.messages.message"]'
search vault-logins "ИБ: неудачные входы" 'event_name:"auth.login.failed"' '["client_ip","app.email","app.reason"]'
search vault-denied "ИБ: отказы ACL и RBAC" 'service:gateway and app.deny_reason:*' '["client_ip","app.route","app.deny_reason","app.user_id","app.role"]'
search vault-errors "Сбои: ответы 5xx и отказы backend" 'http_status >= 500 or tags:backend_down' '["service","http_status","app.uri","message"]'
echo "Kibana: представление vault-logs-* и сохранённые поиски «ИБ: ...» созданы."
