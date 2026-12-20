# Проксирование приложения в HAProxy. X-Real-IP перезаписывается адресом TCP-клиента:
# значение, присланное клиентом, никогда не уходит дальше WAF.
set $haproxy_app http://haproxy:8080;
proxy_pass $haproxy_app;
proxy_http_version 1.1;
proxy_set_header Connection "";
proxy_set_header Host $host;
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header X-Forwarded-For "";
proxy_set_header Forwarded "";
proxy_set_header X-Forwarded-Proto https;
proxy_set_header X-Request-ID $request_id;
proxy_connect_timeout 5s;
proxy_send_timeout 30s;
proxy_read_timeout 30s;
