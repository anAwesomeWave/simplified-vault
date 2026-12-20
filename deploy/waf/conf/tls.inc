# TLS для всех HTTPS-серверов WAF. Сертификат выпускает локальный УЦ
# (scripts/tls.sh); каталог /etc/nginx/tls смонтирован из .secrets/tls/server,
# поэтому после замены файлов достаточно `nginx -s reload` (make tls-rotate).
ssl_certificate     /etc/nginx/tls/server.crt;
ssl_certificate_key /etc/nginx/tls/server.key;
# Профиль Mozilla "intermediate": только TLS 1.2/1.3 и шифры с PFS и AEAD.
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;
ssl_prefer_server_ciphers off;
ssl_session_cache shared:VaultTLS:10m;
ssl_session_timeout 1d;
ssl_session_tickets off;
