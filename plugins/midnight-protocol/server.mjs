import dns from 'node:dns/promises';
import crypto from 'node:crypto';

/**
 * Midnight Protocol — серверный ESM-модуль плагина для Dementia Panel Runtime v2.
 * Монтируется на /api/p/midnight-protocol и управляет установкой контейнера
 * ghcr.io/ghostoftheeleven/midnight-protocol на локальных нодах по SSH,
 * включая переход на HTTPS по домену (Let's Encrypt через Caddy).
 */

const APP_PORT = 8091;
const DEFAULT_WEB_PORT = 8091;
const MIN_WEB_PORT = 1024;
const MAX_WEB_PORT = 65535;
const IMAGE = 'ghcr.io/ghostoftheeleven/midnight-protocol:2.0.0';
const CADDY_IMAGE = 'caddy:2-alpine';
const STATUS_START = '---DEMENTIA_MIDNIGHT_STATUS---';
const HTTPS_ON_START = '---DEMENTIA_MIDNIGHT_HTTPS_ON---';
const HTTPS_ON_END = '---END_DEMENTIA_MIDNIGHT_HTTPS_ON---';
const STATUS_END = '---END_DEMENTIA_MIDNIGHT_STATUS---';
const INSTALL_START = '---DEMENTIA_MIDNIGHT_OK---';
const INSTALL_END = '---END_DEMENTIA_MIDNIGHT_OK---';
const DOMAIN_RE = /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/;

const DEPLOY_SCRIPT = [
  "#!/bin/bash",
  "set -euo pipefail",
  "umask 077",
  "",
  "MODE=\"${MP_MODE:-}\"",
  "WEB_PORT=\"${MP_WEB_PORT:-8091}\"",
  "TOKEN=\"${MP_TOKEN:-}\"",
  "HTTPS_DOMAIN=\"${MP_HTTPS_DOMAIN:-}\"",
  "HTTPS_MODE=\"${MP_HTTPS_MODE:-alpn}\"",
  "HTTPS_PORT_REQ=\"${MP_HTTPS_PORT:-auto}\"",
  "CF_TOKEN=\"${MP_CF_TOKEN:-}\"",
  "EXCLUDE_PORTS=\"${MP_EXCLUDE_PORTS:-}\"",
  "MP_DIR=/opt/dementia-midnight-protocol",
  "IMAGE=ghcr.io/ghostoftheeleven/midnight-protocol:2.0.0",
  "CADDY_IMAGE=caddy:2-alpine",
  "CONTAINER=dementia-midnight-protocol",
  "LEGACY_DIR=/opt/dementia-plugins/midnight-protocol",
  "CADDY_CONTAINER=dementia-midnight-caddy",
  "ACME_CONTAINER=dementia-midnight-acme",
  "ACME_IMAGE=neilpang/acme.sh:latest",
  "NETWORK=dementia-midnight-net",
  "LABEL_KEY=io.dementia-panel.managed",
  "LABEL_VALUE=midnight-protocol",
  "MARKER=\"$MP_DIR/dementia.env\"",
  "STATE_FILE=\"$MP_DIR/system-state\"",
  "CADDYFILE=\"$MP_DIR/Caddyfile\"",
  "STATUS_START='---DEMENTIA_MIDNIGHT_STATUS---'",
  "STATUS_END='---END_DEMENTIA_MIDNIGHT_STATUS---'",
  "INSTALL_START='---DEMENTIA_MIDNIGHT_OK---'",
  "INSTALL_END='---END_DEMENTIA_MIDNIGHT_OK---'",
  "HTTPS_ON_START='---DEMENTIA_MIDNIGHT_HTTPS_ON---'",
  "HTTPS_ON_END='---END_DEMENTIA_MIDNIGHT_HTTPS_ON---'",
  "",
  "if [ \"$EUID\" -ne 0 ]; then",
  "  echo \"Ошибка: скрипт должен выполняться с правами root (sudo)!\" >&2",
  "  exit 1",
  "fi",
  "",
  "case \"$MODE\" in",
  "  install|restart|update|enable_https|disable_https|status|remove) ;;",
  "  *) echo \"Ошибка: неизвестная операция Midnight Protocol\" >&2; exit 1 ;;",
  "esac",
  "",
  "if [ \"$HTTPS_MODE\" != dns ] && [ \"$HTTPS_MODE\" != alpn ]; then",
  "  echo \"Ошибка: некорректный режим HTTPS (ожидается dns или alpn).\" >&2",
  "  exit 1",
  "fi",
  "",
  "if ! [[ \"$WEB_PORT\" =~ ^[0-9]+$ ]] || [ \"$WEB_PORT\" -lt 1024 ] || [ \"$WEB_PORT\" -gt 65535 ]; then",
  "  echo \"Ошибка: некорректный веб-порт Midnight Protocol.\" >&2",
  "  exit 1",
  "fi",
  "",
  "if [ -z \"$TOKEN\" ] && [ \"$MODE\" != remove ] && [ \"$MODE\" != status ]; then",
  "  echo \"Ошибка: не передан токен доступа Midnight Protocol.\" >&2",
  "  exit 1",
  "fi",
  "",
  "validate_domain() {",
  "  [[ \"$1\" =~ ^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$ ]]",
  "}",
  "",
  "container_exists() {",
  "  docker container inspect \"$1\" >/dev/null 2>&1",
  "}",
  "",
  "container_managed() {",
  "  [ \"$(docker container inspect --format \"{{ index .Config.Labels \\\"$LABEL_KEY\\\" }}\" \"$1\" 2>/dev/null || true)\" = \"$LABEL_VALUE\" ]",
  "}",
  "",
  "container_running() {",
  "  [ \"$(docker inspect -f '{{.State.Running}}' \"$1\" 2>/dev/null || true)\" = true ]",
  "}",
  "",
  "container_ip() {",
  "  docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' \"$1\" 2>/dev/null | head -n 1 || true",
  "}",
  "",
  "check_container_name() {",
  "  if container_exists \"$CONTAINER\" && ! container_managed \"$CONTAINER\"; then",
  "    echo \"Ошибка: контейнер $CONTAINER существует, но не принадлежит панели.\" >&2",
  "    exit 1",
  "  fi",
  "  if container_exists \"$CADDY_CONTAINER\" && ! container_managed \"$CADDY_CONTAINER\"; then",
  "    echo \"Ошибка: контейнер $CADDY_CONTAINER существует, но не принадлежит панели.\" >&2",
  "    exit 1",
  "  fi",
  "}",
  "",
  "state_value() {",
  "  local value",
  "  value=$(sed -n \"s/^$1=//p\" \"$STATE_FILE\" 2>/dev/null | head -n 1 || true)",
  "  printf '%s' \"$value\"",
  "}",
  "",
  "set_state() {",
  "  local key=\"$1\" value=\"$2\"",
  "  mkdir -p \"$MP_DIR\"",
  "  if [ -f \"$STATE_FILE\" ]; then",
  "    sed \"/^${key}=/d\" \"$STATE_FILE\" > \"$STATE_FILE.new\"",
  "  else",
  "    : > \"$STATE_FILE.new\"",
  "  fi",
  "  printf '%s=%s\\n' \"$key\" \"$value\" >> \"$STATE_FILE.new\"",
  "  chmod 600 \"$STATE_FILE.new\"",
  "  mv -f \"$STATE_FILE.new\" \"$STATE_FILE\"",
  "}",
  "",
  "marker_value() {",
  "  local value",
  "  value=$(sed -n \"s/^$1=//p\" \"$MARKER\" 2>/dev/null | head -n 1 || true)",
  "  printf '%s' \"$value\"",
  "}",
  "",
  "marker_present() {",
  "  [ -f \"$MARKER\" ] && grep -Fxq 'managed_by=dementia-panel-midnight-protocol' \"$MARKER\"",
  "}",
  "",
  "configured_web_port() {",
  "  local port=''",
  "  if marker_present; then",
  "    port=$(marker_value web_port)",
  "  fi",
  "  if [[ \"$port\" =~ ^[0-9]+$ ]]; then printf '%s' \"$port\"; else printf '%s' \"$WEB_PORT\"; fi",
  "}",
  "",
  "write_marker() {",
  "  local https_enabled=\"$1\" https_domain=\"$2\" web_port=\"$3\" https_mode=\"${4:-alpn}\" https_port=\"${5:-443}\"",
  "  mkdir -p \"$MP_DIR\"",
  "  printf 'managed_by=dementia-panel-midnight-protocol\\nweb_port=%s\\nhttps_enabled=%s\\nhttps_domain=%s\\nhttps_mode=%s\\nhttps_port=%s\\n' \\",
  "    \"$web_port\" \"$https_enabled\" \"$https_domain\" \"$https_mode\" \"$https_port\" > \"$MARKER.new\"",
  "  chmod 600 \"$MARKER.new\"",
  "  mv -f \"$MARKER.new\" \"$MARKER\"",
  "}",
  "",
  "tcp_port_listening() {",
  "  local port=\"$1\"",
  "  if command -v ss >/dev/null 2>&1; then",
  "    ss -H -ltn 2>/dev/null | awk -v port=\"$port\" '$4 ~ (\":\" port \"$\") { found=1 } END { exit !found }'",
  "  elif command -v netstat >/dev/null 2>&1; then",
  "    netstat -lnt 2>/dev/null | awk -v port=\"$port\" '$4 ~ (\":\" port \"$\") { found=1 } END { exit !found }'",
  "  else",
  "    echo \"Ошибка: для проверки портов нужен ss или netstat.\" >&2",
  "    return 2",
  "  fi",
  "}",
  "",
  "open_firewall_port() {",
  "  local port=\"$1\" key=\"$2\"",
  "  if command -v ufw >/dev/null 2>&1; then",
  "    if ! ufw status 2>/dev/null | awk 'NR > 2 {print $1}' | grep -Fxq \"${port}/tcp\"; then",
  "      ufw allow \"${port}/tcp\" >/dev/null",
  "      set_state \"ufw_${key}\" \"$port\"",
  "    fi",
  "  fi",
  "  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then",
  "    if ! firewall-cmd --permanent --query-port=\"${port}/tcp\" >/dev/null 2>&1; then",
  "      firewall-cmd --permanent --add-port=\"${port}/tcp\" >/dev/null",
  "      set_state \"fw_${key}\" \"$port\"",
  "    fi",
  "    firewall-cmd --reload >/dev/null",
  "  fi",
  "  if ! command -v ufw >/dev/null 2>&1 && ! { command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; } && command -v iptables >/dev/null 2>&1; then",
  "    if ! iptables -C INPUT -p tcp --dport \"$port\" -j ACCEPT >/dev/null 2>&1; then",
  "      iptables -I INPUT -p tcp --dport \"$port\" -j ACCEPT >/dev/null 2>&1 || true",
  "      set_state \"ipt_${key}\" \"$port\"",
  "    fi",
  "  fi",
  "}",
  "",
  "close_firewall_port() {",
  "  local key=\"$1\" ufw_port fw_port ipt_port",
  "  ufw_port=$(state_value \"ufw_${key}\")",
  "  fw_port=$(state_value \"fw_${key}\")",
  "  ipt_port=$(state_value \"ipt_${key}\")",
  "  if command -v ufw >/dev/null 2>&1 && [[ \"$ufw_port\" =~ ^[0-9]+$ ]]; then",
  "    ufw --force delete allow \"${ufw_port}/tcp\" >/dev/null 2>&1 || true",
  "    set_state \"ufw_${key}\" ''",
  "  fi",
  "  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1 && [[ \"$fw_port\" =~ ^[0-9]+$ ]]; then",
  "    firewall-cmd --permanent --remove-port=\"${fw_port}/tcp\" >/dev/null 2>&1 || true",
  "    firewall-cmd --reload >/dev/null 2>&1 || true",
  "    set_state \"fw_${key}\" ''",
  "  fi",
  "  if command -v iptables >/dev/null 2>&1 && [[ \"$ipt_port\" =~ ^[0-9]+$ ]]; then",
  "    iptables -D INPUT -p tcp --dport \"$ipt_port\" -j ACCEPT >/dev/null 2>&1 || true",
  "    set_state \"ipt_${key}\" ''",
  "  fi",
  "}",
  "",
  "ensure_docker() {",
  "  if command -v docker >/dev/null 2>&1; then",
  "    docker info >/dev/null 2>&1 || { echo \"Ошибка: Docker не запущен на ноде.\" >&2; exit 1; }",
  "    return",
  "  fi",
  "  if command -v apt-get >/dev/null 2>&1; then",
  "    apt-get update -y </dev/null",
  "    apt-get install -y ca-certificates curl </dev/null",
  "  elif command -v dnf >/dev/null 2>&1; then",
  "    dnf install -y ca-certificates curl dnf-plugins-core </dev/null >/dev/null 2>&1 || true",
  "  elif command -v yum >/dev/null 2>&1; then",
  "    yum install -y ca-certificates curl yum-utils </dev/null >/dev/null 2>&1 || true",
  "  fi",
  "  curl -fsSL https://get.docker.com | sh",
  "  if command -v systemctl >/dev/null 2>&1; then systemctl enable --now docker </dev/null 2>/dev/null || true; fi",
  "  docker info >/dev/null 2>&1 || { echo \"Ошибка: Docker установлен, но не запущен.\" >&2; exit 1; }",
  "}",
  "",
  "app_healthy() {",
  "  local cip",
  "  cip=$(container_ip \"$CONTAINER\")",
  "  if [ -n \"$cip\" ] && curl -fsS --max-time 4 -o /dev/null \"http://${cip}:8091/health\" 2>/dev/null; then",
  "    return 0",
  "  fi",
  "  if curl -fsS --max-time 4 -o /dev/null \"http://127.0.0.1:${WEB_PORT}/health\" 2>/dev/null; then",
  "    return 0",
  "  fi",
  "  return 1",
  "}",
  "",
  "remove_legacy() {",
  "  local legacy_id",
  "  for legacy_id in dementia-plg-midnight-protocol dementia-plugin-midnight-protocol; do",
  "    if container_exists \"$legacy_id\"; then",
  "      docker rm -f \"$legacy_id\" >/dev/null 2>&1 || true",
  "    fi",
  "  done",
  "  for legacy_id in $(docker ps -aq --filter label=dementia.plugin=midnight-protocol 2>/dev/null || true); do",
  "    docker rm -f \"$legacy_id\" >/dev/null 2>&1 || true",
  "  done",
  "  if [ -d \"$LEGACY_DIR\" ]; then",
  "    rm -rf \"$LEGACY_DIR\"",
  "  fi",
  "}",
  "",
  "run_app_http() {",
  "  docker rm -f \"$CONTAINER\" >/dev/null 2>&1 || true",
  "  docker run -d --name \"$CONTAINER\" \\",
  "    --label \"$LABEL_KEY=$LABEL_VALUE\" \\",
  "    --restart unless-stopped \\",
  "    --read-only \\",
  "    --tmpfs /tmp:rw,noexec,nosuid,size=128m \\",
  "    -e PORT=8091 \\",
  "    -e \"ACCESS_TOKEN=$TOKEN\" \\",
  "    -p \"${WEB_PORT}:8091/tcp\" \\",
  "    \"$IMAGE\" >/dev/null",
  "}",
  "",
  "run_app_internal() {",
  "  docker rm -f \"$CONTAINER\" >/dev/null 2>&1 || true",
  "  docker run -d --name \"$CONTAINER\" \\",
  "    --label \"$LABEL_KEY=$LABEL_VALUE\" \\",
  "    --restart unless-stopped \\",
  "    --read-only \\",
  "    --tmpfs /tmp:rw,noexec,nosuid,size=128m \\",
  "    --network \"$NETWORK\" \\",
  "    -e PORT=8091 \\",
  "    -e \"ACCESS_TOKEN=$TOKEN\" \\",
  "    \"$IMAGE\" >/dev/null",
  "}",
  "",
  "write_caddyfile_alpn() {",
  "  printf '{\\n    auto_https disable_redirects\\n}\\n%s {\\n    encode zstd gzip\\n    header {\\n        Strict-Transport-Security \"max-age=31536000; includeSubDomains\"\\n    }\\n    reverse_proxy dementia-midnight-protocol:8091\\n}\\n' \"$HTTPS_DOMAIN\" > \"$CADDYFILE.new\"",
  "  chmod 600 \"$CADDYFILE.new\"",
  "  mv -f \"$CADDYFILE.new\" \"$CADDYFILE\"",
  "}",
  "",
  "write_caddyfile_dns() {",
  "  local https_port=\"$1\"",
  "  printf '{\\n    auto_https off\\n}\\nhttps://%s:%s {\\n    tls /certs/fullchain.pem /certs/privkey.pem\\n    encode zstd gzip\\n    header {\\n        Strict-Transport-Security \"max-age=31536000; includeSubDomains\"\\n    }\\n    reverse_proxy dementia-midnight-protocol:8091\\n}\\n' \"$HTTPS_DOMAIN\" \"$https_port\" > \"$CADDYFILE.new\"",
  "  chmod 600 \"$CADDYFILE.new\"",
  "  mv -f \"$CADDYFILE.new\" \"$CADDYFILE\"",
  "}",
  "",
  "port_excluded() {",
  "  case \",$EXCLUDE_PORTS,\" in",
  "    *,\"$1\",*) return 0 ;;",
  "  esac",
  "  return 1",
  "}",
  "",
  "https_port_candidate_free() {",
  "  local p=\"$1\"",
  "  if port_excluded \"$p\"; then return 1; fi",
  "  if tcp_port_listening \"$p\" && ! container_running \"$CADDY_CONTAINER\"; then return 1; fi",
  "  return 0",
  "}",
  "",
  "pick_https_port() {",
  "  local p",
  "  if [ \"$HTTPS_PORT_REQ\" != auto ]; then",
  "    if ! [[ \"$HTTPS_PORT_REQ\" =~ ^[0-9]+$ ]] || [ \"$HTTPS_PORT_REQ\" -lt 1 ] || [ \"$HTTPS_PORT_REQ\" -gt 65535 ]; then",
  "      echo \"Ошибка: некорректный HTTPS-порт.\" >&2",
  "      exit 1",
  "    fi",
  "    if port_excluded \"$HTTPS_PORT_REQ\"; then",
  "      echo \"Ошибка: HTTPS-порт $HTTPS_PORT_REQ зарезервирован другим сервисом панели.\" >&2",
  "      exit 1",
  "    fi",
  "    if tcp_port_listening \"$HTTPS_PORT_REQ\" && ! container_running \"$CADDY_CONTAINER\"; then",
  "      echo \"Ошибка: TCP-порт $HTTPS_PORT_REQ уже занят на ноде.\" >&2",
  "      exit 1",
  "    fi",
  "    printf '%s' \"$HTTPS_PORT_REQ\"",
  "    return 0",
  "  fi",
  "  for p in 443 8443 2053 2083 2087 2096 \"$WEB_PORT\"; do",
  "    if https_port_candidate_free \"$p\"; then",
  "      printf '%s' \"$p\"",
  "      return 0",
  "    fi",
  "  done",
  "  for p in $(seq 8092 8199); do",
  "    if https_port_candidate_free \"$p\"; then",
  "      printf '%s' \"$p\"",
  "      return 0",
  "    fi",
  "  done",
  "  echo \"Ошибка: не удалось подобрать свободный HTTPS-порт на ноде.\" >&2",
  "  exit 1",
  "}",
  "",
  "issue_cert_dns() {",
  "  mkdir -p \"$MP_DIR/acme\" \"$MP_DIR/certs\"",
  "  chmod 700 \"$MP_DIR/acme\" \"$MP_DIR/certs\"",
  "  echo \"Выпуск сертификата Let's Encrypt по DNS-01 (Cloudflare)...\"",
  "  docker pull \"$ACME_IMAGE\" >/dev/null",
  "  if ! docker run --rm \\",
  "    -v \"$MP_DIR/acme:/acme.sh\" \\",
  "    -e \"CF_Token=$CF_TOKEN\" \\",
  "    \"$ACME_IMAGE\" --issue --dns dns_cf --server letsencrypt -d \"$HTTPS_DOMAIN\" --dnssleep 20 --keylength 2048; then",
  "    echo \"Ошибка: не удалось выпустить сертификат по DNS-01. Проверьте токен Cloudflare (Zone:DNS:Edit) и NS-записи домена.\" >&2",
  "    exit 1",
  "  fi",
  "  if ! docker run --rm \\",
  "    -v \"$MP_DIR/acme:/acme.sh\" \\",
  "    -v \"$MP_DIR/certs:/certs\" \\",
  "    \"$ACME_IMAGE\" --install-cert -d \"$HTTPS_DOMAIN\" --fullchain-file /certs/fullchain.pem --key-file /certs/privkey.pem; then",
  "    echo \"Ошибка: не удалось установить выпущенный сертификат.\" >&2",
  "    exit 1",
  "  fi",
  "  chmod 600 \"$MP_DIR/certs/fullchain.pem\" \"$MP_DIR/certs/privkey.pem\" 2>/dev/null || true",
  "}",
  "",
  "run_acme_daemon() {",
  "  docker rm -f \"$ACME_CONTAINER\" >/dev/null 2>&1 || true",
  "  docker run -d --name \"$ACME_CONTAINER\" \\",
  "    --label \"$LABEL_KEY=$LABEL_VALUE\" \\",
  "    --restart unless-stopped \\",
  "    -v \"$MP_DIR/acme:/acme.sh\" \\",
  "    -v \"$MP_DIR/certs:/certs\" \\",
  "    -e \"CF_Token=$CF_TOKEN\" \\",
  "    \"$ACME_IMAGE\" daemon >/dev/null",
  "}",
  "",
  "remove_acme() {",
  "  if container_exists \"$ACME_CONTAINER\"; then",
  "    docker rm -f \"$ACME_CONTAINER\" >/dev/null 2>&1 || true",
  "  fi",
  "  rm -rf \"$MP_DIR/acme\"",
  "}",
  "",
  "run_caddy() {",
  "  local https_port=\"$1\" mode=\"${2:-alpn}\"",
  "  docker rm -f \"$CADDY_CONTAINER\" >/dev/null 2>&1 || true",
  "  mkdir -p \"$MP_DIR/caddy/data\" \"$MP_DIR/caddy/config\"",
  "  chmod 700 \"$MP_DIR/caddy\"",
  "  local cert_args=()",
  "  if [ \"$mode\" = dns ]; then",
  "    cert_args=(-v \"$MP_DIR/certs:/certs:ro\")",
  "  fi",
  "  docker run -d --name \"$CADDY_CONTAINER\" \\",
  "    --label \"$LABEL_KEY=$LABEL_VALUE\" \\",
  "    --restart unless-stopped \\",
  "    --network \"$NETWORK\" \\",
  "    -p \"${https_port}:${https_port}/tcp\" \\",
  "    -v \"$CADDYFILE:/etc/caddy/Caddyfile:ro\" \\",
  "    \"${cert_args[@]+\"${cert_args[@]}\"}\" \\",
  "    -v \"$MP_DIR/caddy/data:/data\" \\",
  "    -v \"$MP_DIR/caddy/config:/config\" \\",
  "    \"$CADDY_IMAGE\" >/dev/null",
  "}",
  "",
  "wait_app_ready() {",
  "  local ready=0",
  "  for _ in $(seq 1 30); do",
  "    if container_running \"$CONTAINER\" && app_healthy; then",
  "      ready=1",
  "      break",
  "    fi",
  "    sleep 1",
  "  done",
  "  if [ \"$ready\" != 1 ]; then",
  "    echo \"Ошибка: Midnight Protocol не запустился или не отвечает на /health.\" >&2",
  "    docker logs --tail 30 \"$CONTAINER\" >&2 || true",
  "    return 1",
  "  fi",
  "}",
  "",
  "case \"$MODE\" in",
  "  install)",
  "    if [ -e \"$MP_DIR\" ] && ! marker_present; then",
  "      echo \"Ошибка: каталог $MP_DIR существует, но не принадлежит панели.\" >&2",
  "      exit 1",
  "    fi",
  "    ensure_docker",
  "    check_container_name",
  "    if ! command -v ss >/dev/null 2>&1 && ! command -v netstat >/dev/null 2>&1; then",
  "      echo \"Ошибка: для проверки портов нужен ss или netstat.\" >&2",
  "      exit 1",
  "    fi",
  "    echo \"Загрузка образа Midnight Protocol...\"",
  "    if command -v timeout >/dev/null 2>&1; then",
  "      timeout -s TERM -k 30 1080 docker pull \"$IMAGE\"",
  "    else",
  "      docker pull \"$IMAGE\"",
  "    fi",
  "    remove_legacy",
  "    if container_running \"$CONTAINER\"; then docker stop \"$CONTAINER\" >/dev/null; fi",
  "    docker rm -f \"$CONTAINER\" >/dev/null 2>&1 || true",
  "    if tcp_port_listening \"$WEB_PORT\"; then",
  "      echo \"Ошибка: TCP-порт $WEB_PORT уже занят на ноде.\" >&2",
  "      exit 1",
  "    fi",
  "    mkdir -p \"$MP_DIR\"",
  "    chmod 700 \"$MP_DIR\"",
  "    [ -f \"$STATE_FILE\" ] || : > \"$STATE_FILE\"",
  "    chmod 600 \"$STATE_FILE\"",
  "    docker network rm \"$NETWORK\" >/dev/null 2>&1 || true",
  "    if container_exists \"$CADDY_CONTAINER\"; then docker rm -f \"$CADDY_CONTAINER\" >/dev/null 2>&1 || true; fi",
  "    close_firewall_port p80",
  "    close_firewall_port p443",
  "    run_app_http",
  "    open_firewall_port \"$WEB_PORT\" web",
  "    write_marker 0 '' \"$WEB_PORT\"",
  "    if ! wait_app_ready; then exit 1; fi",
  "    printf '%s\\n' \"$INSTALL_START\"",
  "    printf 'web_port=%s\\n' \"$WEB_PORT\"",
  "    printf '%s\\n' \"$INSTALL_END\"",
  "    ;;",
  "  restart)",
  "    ensure_docker",
  "    check_container_name",
  "    if container_exists \"$CONTAINER\"; then docker restart \"$CONTAINER\" >/dev/null; fi",
  "    if [ \"$(marker_value https_enabled)\" = 1 ] && container_exists \"$CADDY_CONTAINER\"; then",
  "      docker restart \"$CADDY_CONTAINER\" >/dev/null",
  "    fi",
  "    if [ \"$(marker_value https_enabled)\" = 1 ] && [ \"$(marker_value https_mode)\" = dns ] && container_exists \"$ACME_CONTAINER\"; then",
  "      docker restart \"$ACME_CONTAINER\" >/dev/null 2>&1 || true",
  "    fi",
  "    if ! container_running \"$CONTAINER\"; then",
  "      echo \"Ошибка: контейнер Midnight Protocol не запущен после перезапуска.\" >&2",
  "      exit 1",
  "    fi",
  "    printf '%s\\n' '---DEMENTIA_MIDNIGHT_RESTARTED---'",
  "    ;;",
  "  update)",
  "    ensure_docker",
  "    check_container_name",
  "    if ! container_exists \"$CONTAINER\"; then",
  "      echo \"Ошибка: Midnight Protocol не установлен на этой ноде.\" >&2",
  "      exit 1",
  "    fi",
  "    CUR_PORT=$(configured_web_port)",
  "    WEB_PORT=\"$CUR_PORT\"",
  "    HTTPS_NOW=$(marker_value https_enabled)",
  "    DOMAIN_NOW=$(marker_value https_domain)",
  "    echo \"Обновление образа Midnight Protocol...\"",
  "    if command -v timeout >/dev/null 2>&1; then",
  "      timeout -s TERM -k 30 1080 docker pull \"$IMAGE\"",
  "    else",
  "      docker pull \"$IMAGE\"",
  "    fi",
  "    if [ \"$HTTPS_NOW\" = 1 ] && validate_domain \"$DOMAIN_NOW\"; then",
  "      docker pull \"$CADDY_IMAGE\"",
  "      HTTPS_DOMAIN=\"$DOMAIN_NOW\"",
  "      MODE_NOW=$(marker_value https_mode)",
  "      PORT_NOW=$(marker_value https_port)",
  "      [[ \"$PORT_NOW\" =~ ^[0-9]+$ ]] || PORT_NOW=443",
  "      if [ \"$MODE_NOW\" = dns ]; then",
  "        write_caddyfile_dns \"$PORT_NOW\"",
  "        run_app_internal",
  "        run_caddy \"$PORT_NOW\" dns",
  "        if container_exists \"$ACME_CONTAINER\"; then docker restart \"$ACME_CONTAINER\" >/dev/null 2>&1 || true; fi",
  "      else",
  "        write_caddyfile_alpn",
  "        run_app_internal",
  "        run_caddy 443 alpn",
  "      fi",
  "      write_marker 1 \"$DOMAIN_NOW\" \"$WEB_PORT\" \"$MODE_NOW\" \"$PORT_NOW\"",
  "      if ! container_running \"$CONTAINER\" || ! container_running \"$CADDY_CONTAINER\"; then",
  "        echo \"Ошибка: контейнеры Midnight Protocol или Caddy не запущены после обновления.\" >&2",
  "        exit 1",
  "      fi",
  "    else",
  "      if container_exists \"$CADDY_CONTAINER\"; then docker rm -f \"$CADDY_CONTAINER\" >/dev/null 2>&1 || true; fi",
  "      docker network rm \"$NETWORK\" >/dev/null 2>&1 || true",
  "      run_app_http",
  "      open_firewall_port \"$WEB_PORT\" web",
  "      write_marker 0 '' \"$WEB_PORT\"",
  "    fi",
  "    if ! wait_app_ready; then exit 1; fi",
  "    printf '%s\\n' '---DEMENTIA_MIDNIGHT_UPDATED---'",
  "    ;;",
  "  enable_https)",
  "    ensure_docker",
  "    check_container_name",
  "    if ! validate_domain \"$HTTPS_DOMAIN\"; then",
  "      echo \"Ошибка: некорректный домен для HTTPS.\" >&2",
  "      exit 1",
  "    fi",
  "    if ! container_exists \"$CONTAINER\"; then",
  "      echo \"Ошибка: Midnight Protocol не установлен на этой ноде.\" >&2",
  "      exit 1",
  "    fi",
  "    CUR_PORT=$(configured_web_port)",
  "    WEB_PORT=\"$CUR_PORT\"",
  "    mkdir -p \"$MP_DIR\"",
  "    chmod 700 \"$MP_DIR\"",
  "    if [ \"$HTTPS_MODE\" = dns ]; then",
  "      ROOT_DOMAIN=\"${HTTPS_DOMAIN#*.}\"",
  "      echo \"Проверка токена Cloudflare на доступ к зоне: $ROOT_DOMAIN...\"",
  "      ZONE_RESP=$(curl -fsS --max-time 8 -H \"Authorization: Bearer $CF_TOKEN\" \"https://api.cloudflare.com/client/v4/zones?name=$ROOT_DOMAIN\" 2>/dev/null || echo \"\")",
  "      ZONE_ID=$(echo \"$ZONE_RESP\" | grep -o '\"id\":\"[^\"]*\"' | head -n 1 | cut -d'\"' -f4 || true)",
  "      if [ -z \"$ZONE_ID\" ]; then",
  "        echo \"Ошибка: не удалось получить Zone ID для $ROOT_DOMAIN. Убедитесь, что токен имеет права Zone:Read и Zone:DNS:Edit.\" >&2",
  "        exit 1",
  "      fi",
  "      if [ -z \"$CF_TOKEN\" ]; then",
  "        echo \"Ошибка: не передан API-токен Cloudflare для выпуска сертификата по DNS-01.\" >&2",
  "        exit 1",
  "      fi",
  "      HTTPS_PORT_FINAL=$(pick_https_port)",
  "      echo \"Выбран HTTPS-порт: $HTTPS_PORT_FINAL\"",
  "      docker pull \"$ACME_IMAGE\" >/dev/null",
  "      mkdir -p \"$MP_DIR/acme\" \"$MP_DIR/certs\"",
  "      chmod 700 \"$MP_DIR/acme\" \"$MP_DIR/certs\"",
  "      echo \"Выпуск сертификата Let\'s Encrypt по DNS-01 с --debug...\"",
  "      if ! docker run --rm -v \"$MP_DIR/acme:/acme.sh\" -e \"CF_Token=$CF_TOKEN\" -e \"CF_Zone_ID=$ZONE_ID\" \"$ACME_IMAGE\" --issue --dns dns_cf --server letsencrypt -d \"$HTTPS_DOMAIN\" --dnssleep 20 --keylength 2048 --debug 2>&1 | tee /tmp/acme-debug.log; then",
  "        echo \"Ошибка: acme.sh вернул ошибку. Последние строки лога:\" >&2",
  "        tail -n 20 /tmp/acme-debug.log >&2",
  "        exit 1",
  "      fi",
  "      if ! docker run --rm -v \"$MP_DIR/acme:/acme.sh\" -v \"$MP_DIR/certs:/certs\" \"$ACME_IMAGE\" --install-cert -d \"$HTTPS_DOMAIN\" --fullchain-file /certs/fullchain.pem --key-file /certs/privkey.pem; then",
  "        echo \"Ошибка: не удалось установить выпущенный сертификат.\" >&2",
  "        exit 1",
  "      fi",
  "      chmod 600 \"$MP_DIR/certs/fullchain.pem\" \"$MP_DIR/certs/privkey.pem\" 2>/dev/null || true",
  "      docker pull \"$CADDY_IMAGE\"",
  "      docker network inspect \"$NETWORK\" >/dev/null 2>&1 || docker network create \"$NETWORK\" >/dev/null",
  "      write_caddyfile_dns \"$HTTPS_PORT_FINAL\"",
  "      run_app_internal",
  "      run_caddy \"$HTTPS_PORT_FINAL\" dns",
  "      run_acme_daemon",
  "      close_firewall_port web",
  "      open_firewall_port \"$HTTPS_PORT_FINAL\" phttps",
  "      write_marker 1 \"$HTTPS_DOMAIN\" \"$WEB_PORT\" dns \"$HTTPS_PORT_FINAL\"",
  "    else",
  "      if tcp_port_listening 443 && ! container_running \"$CADDY_CONTAINER\"; then",
  "        echo \"Ошибка: порт 443 уже занят другим сервисом на ноде.\" >&2",
  "        exit 1",
  "      fi",
  "      HTTPS_PORT_FINAL=443",
  "      docker pull \"$CADDY_IMAGE\"",
  "      docker network inspect \"$NETWORK\" >/dev/null 2>&1 || docker network create \"$NETWORK\" >/dev/null",
  "      write_caddyfile_alpn",
  "      run_app_internal",
  "      run_caddy 443 alpn",
  "      close_firewall_port web",
  "      open_firewall_port 443 p443",
  "      write_marker 1 \"$HTTPS_DOMAIN\" \"$WEB_PORT\" alpn 443",
  "    fi",
  "    if ! container_running \"$CONTAINER\" || ! container_running \"$CADDY_CONTAINER\"; then",
  "      echo \"Ошибка: контейнеры Midnight Protocol или Caddy не запущены.\" >&2",
  "      docker logs --tail 20 \"$CADDY_CONTAINER\" >&2 || true",
  "      exit 1",
  "    fi",
  "    if ! wait_app_ready; then exit 1; fi",
  "    printf '%s\\n' \"$HTTPS_ON_START\"",
  "    printf 'https_port=%s\\n' \"$HTTPS_PORT_FINAL\"",
  "    printf 'https_mode=%s\\n' \"$HTTPS_MODE\"",
  "    printf '%s\\n' \"$HTTPS_ON_END\"",
  "    ;;",
  "  disable_https)",
  "    ensure_docker",
  "    check_container_name",
  "    CUR_PORT=$(configured_web_port)",
  "    WEB_PORT=\"$CUR_PORT\"",
  "    if tcp_port_listening \"$WEB_PORT\" && ! container_running \"$CONTAINER\"; then",
  "      echo \"Ошибка: TCP-порт $WEB_PORT уже занят на ноде.\" >&2",
  "      exit 1",
  "    fi",
  "    if container_exists \"$CADDY_CONTAINER\"; then docker rm -f \"$CADDY_CONTAINER\" >/dev/null 2>&1 || true; fi",
  "    remove_acme",
  "    close_firewall_port p80",
  "    close_firewall_port p443",
  "    close_firewall_port phttps",
  "    docker network rm \"$NETWORK\" >/dev/null 2>&1 || true",
  "    run_app_http",
  "    open_firewall_port \"$WEB_PORT\" web",
  "    write_marker 0 '' \"$WEB_PORT\"",
  "    if ! wait_app_ready; then exit 1; fi",
  "    printf '%s\\n' '---DEMENTIA_MIDNIGHT_HTTPS_OFF---'",
  "    ;;",
  "  status)",
  "    if ! command -v docker >/dev/null 2>&1; then",
  "      printf '%s\\n' \"$STATUS_START\" 'app=missing' 'caddy=missing' 'https_enabled=0' 'https_domain=' 'https_mode=alpn' 'https_port=443' \"web_port=$(configured_web_port)\" 'healthy=0' \"$STATUS_END\"",
  "      exit 0",
  "    fi",
  "    docker info >/dev/null 2>&1 || { echo \"Ошибка: Docker не запущен на ноде.\" >&2; exit 1; }",
  "    check_container_name",
  "    if container_managed \"$CONTAINER\"; then",
  "      if container_running \"$CONTAINER\"; then app_state=running; else app_state=stopped; fi",
  "    else",
  "      app_state=missing",
  "    fi",
  "    if container_managed \"$CADDY_CONTAINER\"; then",
  "      if container_running \"$CADDY_CONTAINER\"; then caddy_state=running; else caddy_state=stopped; fi",
  "    else",
  "      caddy_state=missing",
  "    fi",
  "    healthy=0",
  "    if [ \"$app_state\" = running ] && command -v curl >/dev/null 2>&1; then",
  "      WEB_PORT=$(configured_web_port)",
  "      if app_healthy; then healthy=1; fi",
  "    fi",
  "    printf '%s\\n' \"$STATUS_START\"",
  "    printf 'app=%s\\n' \"$app_state\"",
  "    printf 'caddy=%s\\n' \"$caddy_state\"",
  "    printf 'https_enabled=%s\\n' \"$(marker_value https_enabled || printf '0')\"",
  "    printf 'https_domain=%s\\n' \"$(marker_value https_domain)\"",
  "    printf 'https_mode=%s\\n' \"$(marker_value https_mode)\"",
  "    printf 'https_port=%s\\n' \"$(marker_value https_port)\"",
  "    printf 'web_port=%s\\n' \"$(configured_web_port)\"",
  "    printf 'healthy=%s\\n' \"$healthy\"",
  "    printf '%s\\n' \"$STATUS_END\"",
  "    ;;",
  "  remove)",
  "    if command -v docker >/dev/null 2>&1; then",
  "      docker info >/dev/null 2>&1 || { echo \"Ошибка: Docker не запущен на ноде.\" >&2; exit 1; }",
  "      if container_managed \"$CONTAINER\"; then docker rm -f \"$CONTAINER\" >/dev/null; fi",
  "      if container_managed \"$CADDY_CONTAINER\"; then docker rm -f \"$CADDY_CONTAINER\" >/dev/null 2>&1 || true; fi",
  "      if container_exists \"$ACME_CONTAINER\"; then docker rm -f \"$ACME_CONTAINER\" >/dev/null 2>&1 || true; fi",
  "      remove_legacy",
  "      docker network rm \"$NETWORK\" >/dev/null 2>&1 || true",
  "    fi",
  "    if marker_present; then",
  "      close_firewall_port web",
  "      close_firewall_port p80",
  "      close_firewall_port p443",
  "      close_firewall_port phttps",
  "      rm -rf \"$MP_DIR\"",
  "    fi",
  "    printf '%s\\n' '---DEMENTIA_MIDNIGHT_REMOVED---'",
  "    ;;",
  "esac",
].join('\n') + '\n';

function formatEndpointHost(host) {
  const value = String(host ?? '').trim();
  return value.includes(':') && !value.startsWith('[') ? `[${value}]` : value;
}

function parseWebPort(raw, fallback = DEFAULT_WEB_PORT) {
  if (raw === undefined || raw === null || raw === '') return fallback;
  const num = Number(raw);
  if (!Number.isInteger(num) || num < MIN_WEB_PORT || num > MAX_WEB_PORT || num === 3000) {
    return null;
  }
  return num;
}

function parseBlock(output, startMarker, endMarker) {
  const start = output.indexOf(startMarker);
  const end = output.indexOf(endMarker, start + startMarker.length);
  if (start < 0 || end < 0) return null;
  const values = new Map();
  for (const line of output.slice(start + startMarker.length, end).trim().split(/\r?\n/)) {
    const sep = line.indexOf('=');
    if (sep > 0) values.set(line.slice(0, sep), line.slice(sep + 1));
  }
  return values;
}

function baseUrl(server, row) {
  if (row?.https_enabled && row?.https_domain) {
    const port = Number(row.https_port) || 443;
    return port === 443 ? `https://${row.https_domain}` : `https://${row.https_domain}:${port}`;
  }
  return `http://${formatEndpointHost(server.host)}:${row?.web_port ?? DEFAULT_WEB_PORT}`;
}

function newToken() {
  return crypto.randomBytes(16).toString('hex');
}

export function register(ctx) {
  const { router, db, transaction, asyncHandler, HttpError, parseId, ssh, events, live, encryptSecret, decryptSecret } = ctx;
  const deletingNodes = new Set();

  db.exec(`
    CREATE TABLE IF NOT EXISTS plugin_midnight_instances (
      server_id INTEGER PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
      web_port INTEGER NOT NULL DEFAULT 8091,
      access_token_enc TEXT,
      https_enabled INTEGER NOT NULL DEFAULT 0,
      https_domain TEXT NOT NULL DEFAULT '',
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    )
  `);

  for (const ddl of [
    'ALTER TABLE plugin_midnight_instances ADD COLUMN https_port INTEGER NOT NULL DEFAULT 443',
    "ALTER TABLE plugin_midnight_instances ADD COLUMN https_mode TEXT NOT NULL DEFAULT 'alpn'",
  ]) {
    try {
      db.exec(ddl);
    } catch {
    }
  }

  const inTransaction = (fn) => (typeof transaction === 'function' ? transaction(fn) : fn());

  function readInstance(serverId) {
    return db.prepare(
      'SELECT server_id, web_port, access_token_enc, https_enabled, https_domain, https_port, https_mode, updated_at FROM plugin_midnight_instances WHERE server_id = ?'
    ).get(serverId);
  }

  function writeInstance(serverId, patch) {
    inTransaction(() => {
      const previous = readInstance(serverId);
      if (!previous) {
        db.prepare(`
          INSERT INTO plugin_midnight_instances (server_id, web_port, access_token_enc, https_enabled, https_domain, https_port, https_mode, updated_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'))
        `).run(
          serverId,
          patch.web_port ?? DEFAULT_WEB_PORT,
          patch.access_token_enc ?? null,
          patch.https_enabled ? 1 : 0,
          patch.https_domain ?? '',
          patch.https_port ?? 443,
          patch.https_mode ?? 'alpn',
        );
        return;
      }
      db.prepare(`
        UPDATE plugin_midnight_instances
        SET web_port = ?, access_token_enc = ?, https_enabled = ?, https_domain = ?, https_port = ?, https_mode = ?, updated_at = datetime('now')
        WHERE server_id = ?
      `).run(
        patch.web_port ?? previous.web_port,
        patch.access_token_enc !== undefined ? patch.access_token_enc : previous.access_token_enc,
        (patch.https_enabled !== undefined ? patch.https_enabled : Boolean(previous.https_enabled)) ? 1 : 0,
        patch.https_domain !== undefined ? patch.https_domain : previous.https_domain,
        patch.https_port !== undefined ? patch.https_port : (Number(previous.https_port) || 443),
        patch.https_mode !== undefined ? patch.https_mode : (previous.https_mode || 'alpn'),
        serverId,
      );
    });
  }

  function deleteInstance(serverId) {
    db.prepare('DELETE FROM plugin_midnight_instances WHERE server_id = ?').run(serverId);
  }

  function decryptToken(row) {
    if (!row?.access_token_enc) return null;
    try {
      return decryptSecret(row.access_token_enc);
    } catch {
      return null;
    }
  }

  function readLegacyToken(serverId) {
    try {
      const row = db.prepare(
        "SELECT config_json FROM server_plugin_instances WHERE server_id = ? AND plugin_id = 'midnight-protocol'"
      ).get(serverId);
      if (!row?.config_json) return null;
      const token = JSON.parse(row.config_json)?.env?.ACCESS_TOKEN;
      return typeof token === 'string' && token.length > 0 ? token : null;
    } catch {
      return null;
    }
  }

  function cleanupLegacyDbRow(serverId) {
    try {
      db.prepare(
        "DELETE FROM server_plugin_instances WHERE server_id = ? AND plugin_id = 'midnight-protocol'"
      ).run(serverId);
    } catch {
    }
  }

  function readPanelCfToken() {
    try {
      const row = db.prepare("SELECT value FROM settings WHERE key = 'cf_token'").get();
      if (!row?.value) return null;
      const value = decryptSecret(row.value);
      return typeof value === 'string' && value.length > 0 ? value : null;
    } catch {
      return null;
    }
  }

  function cfTokenSaved() {
    return Boolean(readPanelCfToken());
  }

  function ensureToken(serverId) {
    const row = readInstance(serverId);
    const existing = decryptToken(row);
    if (existing) return existing;
    const token = readLegacyToken(serverId) || newToken();
    writeInstance(serverId, { access_token_enc: encryptSecret(token) });
    return token;
  }

  function loadServer(serverId) {
    const server = db.prepare('SELECT * FROM servers WHERE id = ?').get(serverId);
    if (!server) throw new HttpError(404, `Сервер #${serverId} не найден`);
    if (server.remote_panel_id) throw new HttpError(400, 'Это нода партнёра: у неё нет SSH-доступа');
    return server;
  }

  function ensureNotMigrating() {
    if (ctx.migration?.isBackgroundPaused?.()) {
      throw new HttpError(423, 'Операции с нодами приостановлены на время переноса панели');
    }
  }

  function ensureNodeNotDeleting(serverId) {
    if (deletingNodes.has(serverId)) throw new HttpError(409, 'Нода удаляется из панели');
  }

  function assertPortsFree(server, ports, label) {
    if (typeof ctx.getUsedPorts !== 'function') return;
    const used = ctx.getUsedPorts(server);
    const conflicts = ports.filter((port) => used?.has?.(port));
    if (conflicts.length > 0) {
      throw new HttpError(409, `Порты ${label} на ноде уже заняты другими сервисами: ${conflicts.join(', ')}`);
    }
  }

  async function runScript(server, mode, { webPort = DEFAULT_WEB_PORT, token = '', domain = '', httpsMode = '', httpsPort = '', cfToken = '', excludePorts = '' } = {}) {
    const credentials = ssh.getCredentials(server);
    const envParts = [
      `MP_MODE=${ssh.shellQuote(mode)}`,
      `MP_WEB_PORT=${ssh.shellQuote(String(webPort))}`,
    ];
    if (token) envParts.push(`MP_TOKEN=${ssh.shellQuote(token)}`);
    if (domain) envParts.push(`MP_HTTPS_DOMAIN=${ssh.shellQuote(domain)}`);
    if (httpsMode) envParts.push(`MP_HTTPS_MODE=${ssh.shellQuote(httpsMode)}`);
    if (httpsPort) envParts.push(`MP_HTTPS_PORT=${ssh.shellQuote(String(httpsPort))}`);
    if (cfToken) envParts.push(`MP_CF_TOKEN=${ssh.shellQuote(cfToken)}`);
    if (excludePorts) envParts.push(`MP_EXCLUDE_PORTS=${ssh.shellQuote(excludePorts)}`);
    const command = `${ssh.sudo(credentials)}env ${envParts.join(' ')} bash -c 'script=$(cat); exec bash -c "$script" midnight-protocol'`;
    let result;
    const timeoutMs = mode === 'enable_https'
      ? 180 * 1000
      : mode === 'install' || mode === 'update'
        ? 20 * 60 * 1000
        : 3 * 60 * 1000;
    try {
      result = await ssh.executeCommand(credentials, command, {
        stdin: DEPLOY_SCRIPT,
        input: DEPLOY_SCRIPT,
        timeoutMs,
      });
    } catch {
      throw new HttpError(502, `Не удалось подключиться по SSH для операции Midnight Protocol (${mode})`);
    }
    if (result.code !== 0) {
      const detail = result.stderr.trim().slice(0, 350);
      const verb = {
        install: 'установить',
        restart: 'перезапустить',
        update: 'обновить',
        enable_https: 'перевести на HTTPS',
        disable_https: 'вернуть на HTTP',
        remove: 'удалить',
        status: 'проверить',
      }[mode] || 'выполнить операцию с';
      throw new HttpError(502, `Не удалось ${verb} Midnight Protocol${detail ? `: ${detail}` : ` (код ${result.code})`}`);
    }
    return result;
  }

  function parseStatus(output, server, saved) {
    const values = parseBlock(output, STATUS_START, STATUS_END);
    if (!values) throw new HttpError(502, 'Скрипт не вернул состояние Midnight Protocol');
    const app = values.get('app');
    if (!['running', 'stopped', 'missing'].includes(app ?? '')) {
      throw new HttpError(502, 'Скрипт вернул некорректное состояние контейнера Midnight Protocol');
    }
    const caddy = values.get('caddy') || 'missing';
    const webPort = parseWebPort(values.get('web_port'), saved?.web_port ?? DEFAULT_WEB_PORT) ?? DEFAULT_WEB_PORT;
    const httpsEnabled = values.get('https_enabled') === '1';
    const httpsDomain = (values.get('https_domain') || '').trim();
    const httpsPort = Number(values.get('https_port')) || 443;
    const httpsMode = values.get('https_mode') === 'dns' ? 'dns' : 'alpn';
    const status = app === 'missing' ? 'not_installed' : app;
    const row = {
      web_port: webPort,
      https_enabled: httpsEnabled,
      https_domain: httpsDomain,
      https_port: httpsPort,
      https_mode: httpsMode,
    };
    return {
      status,
      app_running: app === 'running',
      caddy_running: caddy === 'running',
      caddy_state: caddy,
      healthy: values.get('healthy') === '1',
      web_port: webPort,
      https_enabled: httpsEnabled,
      https_domain: httpsDomain,
      https_port: httpsPort,
      https_mode: httpsMode,
      web_url: baseUrl(server, row),
      has_token: Boolean(saved?.access_token_enc),
      cf_token_saved: cfTokenSaved(),
    };
  }

  function runForServer(serverId, fn) {
    ensureNodeNotDeleting(serverId);
    return ssh.runExclusive(serverId, async () => {
      ensureNodeNotDeleting(serverId);
      ensureNotMigrating();
      const server = loadServer(serverId);
      return fn(server);
    });
  }

  async function removeMidnight(serverId, server) {
    const saved = readInstance(serverId);
    const result = await runScript(server, 'remove', { webPort: saved?.web_port ?? DEFAULT_WEB_PORT });
    if (!result.stdout.includes('---DEMENTIA_MIDNIGHT_REMOVED---')) {
      throw new HttpError(502, 'Скрипт не подтвердил удаление Midnight Protocol');
    }
    deleteInstance(serverId);
    cleanupLegacyDbRow(serverId);
    events.log('info', 'midnight.removed', `Midnight Protocol удалён с ноды «${server.name}»`, { kind: 'server', id: serverId });
  }

  function presentRow(row, host) {
    const installed = row.mp_server_id !== null && row.mp_server_id !== undefined;
    const instance = {
      web_port: row.web_port ?? DEFAULT_WEB_PORT,
      https_enabled: Boolean(row.https_enabled),
      https_domain: row.https_domain || '',
      https_port: row.https_port ?? 443,
      https_mode: row.https_mode || 'alpn',
    };
    return {
      id: row.id,
      name: row.name,
      host: row.host,
      status: row.status,
      installed,
      web_port: instance.web_port,
      https_enabled: instance.https_enabled,
      https_domain: instance.https_domain,
      https_port: instance.https_port,
      https_mode: instance.https_mode,
      web_url: installed ? baseUrl({ host }, instance) : null,
      has_token: Boolean(row.access_token_enc),
      cf_token_saved: cfTokenSaved(),
      updated_at: row.mp_updated_at ?? null,
    };
  }

  router.get('/servers', asyncHandler(async (_req, res) => {
    const rows = db.prepare(`
      SELECT
        s.id,
        s.name,
        s.host,
        s.status,
        i.server_id AS mp_server_id,
        i.web_port,
        i.access_token_enc,
        i.https_enabled,
        i.https_domain,
        i.https_port,
        i.https_mode,
        i.updated_at AS mp_updated_at
      FROM servers s
      LEFT JOIN plugin_midnight_instances i ON i.server_id = s.id
      WHERE s.remote_panel_id IS NULL
      ORDER BY s.id ASC
    `).all();
    res.json({ servers: rows.map((row) => presentRow(row, row.host)) });
  }));

  router.get('/servers/:id/status', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const outcome = await runForServer(id, async (server) => {
      const saved = readInstance(id);
      const result = await runScript(server, 'status', { webPort: saved?.web_port ?? DEFAULT_WEB_PORT });
      const parsed = parseStatus(result.stdout, server, saved);
      if (parsed.status !== 'not_installed') {
        writeInstance(id, {
          web_port: parsed.web_port,
          https_enabled: parsed.https_enabled,
          https_domain: parsed.https_domain,
          https_port: parsed.https_port,
          https_mode: parsed.https_mode,
        });
        parsed.has_token = Boolean(readInstance(id)?.access_token_enc);
      }
      return parsed;
    });
    live.notify(['servers']);
    res.json(outcome);
  }));

  router.get('/servers/:id/credentials', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const server = loadServer(id);
    const saved = readInstance(id);
    if (!saved) throw new HttpError(404, 'Midnight Protocol не установлен на этой ноде');
    const token = decryptToken(saved);
    if (!token) throw new HttpError(500, 'Не удалось расшифровать токен доступа Midnight Protocol');
    const url = baseUrl(server, saved);
    res.json({
      web_url: url,
      open_url: `${url}/?token=${token}`,
      token,
      web_port: saved.web_port,
      https_enabled: Boolean(saved.https_enabled),
      https_domain: saved.https_domain || '',
      https_port: Number(saved.https_port) || 443,
      https_mode: saved.https_mode || 'alpn',
    });
  }));

  router.post('/servers/:id', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const requestedPort = parseWebPort(req.body?.web_port, DEFAULT_WEB_PORT);
    if (!requestedPort) {
      throw new HttpError(400, 'Порт веб-интерфейса должен быть числом от 1024 до 65535 (кроме 3000)');
    }
    const outcome = await runForServer(id, async (server) => {
      const existing = readInstance(id);
      const targetPort = existing?.web_port ?? requestedPort;
      if (!existing) {
        assertPortsFree(server, [targetPort], 'Midnight Protocol');
      }
      const token = ensureToken(id);
      const result = await runScript(server, 'install', { webPort: targetPort, token });
      const values = parseBlock(result.stdout, INSTALL_START, INSTALL_END);
      if (!values) throw new HttpError(502, 'Скрипт не подтвердил успешную установку Midnight Protocol');
      const finalPort = parseWebPort(values.get('web_port'), targetPort) ?? targetPort;
      writeInstance(id, { web_port: finalPort, https_enabled: false, https_domain: '' });
      cleanupLegacyDbRow(id);
      events.log('info', 'midnight.installed', `Midnight Protocol установлен на ноде «${server.name}» (веб-порт ${finalPort})`, {
        kind: 'server',
        id,
      });
      try {
        const statusResult = await runScript(server, 'status', { webPort: finalPort });
        const parsed = parseStatus(statusResult.stdout, server, readInstance(id));
        parsed.has_token = true;
        return parsed;
      } catch {
        return {
          status: 'running',
          app_running: true,
          caddy_running: false,
          caddy_state: 'missing',
          healthy: true,
          web_port: finalPort,
          https_enabled: false,
          https_domain: '',
          web_url: `http://${formatEndpointHost(server.host)}:${finalPort}`,
          has_token: true,
        };
      }
    });
    live.notify(['servers']);
    res.json(outcome);
  }));

  router.post('/servers/:id/restart', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const outcome = await runForServer(id, async (server) => {
      const saved = readInstance(id);
      if (!saved) throw new HttpError(404, 'Midnight Protocol не установлен на этой ноде');
      const token = decryptToken(saved) || ensureToken(id);
      const result = await runScript(server, 'restart', { webPort: saved.web_port, token });
      if (!result.stdout.includes('---DEMENTIA_MIDNIGHT_RESTARTED---')) {
        throw new HttpError(502, 'Скрипт не подтвердил перезапуск Midnight Protocol');
      }
      events.log('info', 'midnight.restarted', `Midnight Protocol перезапущен на ноде «${server.name}»`, { kind: 'server', id });
      const statusResult = await runScript(server, 'status', { webPort: saved.web_port });
      return parseStatus(statusResult.stdout, server, readInstance(id));
    });
    res.json(outcome);
  }));

  router.post('/servers/:id/update', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const outcome = await runForServer(id, async (server) => {
      const saved = readInstance(id);
      if (!saved) throw new HttpError(404, 'Midnight Protocol не установлен на этой ноде');
      const token = decryptToken(saved) || ensureToken(id);
      const result = await runScript(server, 'update', {
        webPort: saved.web_port,
        token,
        domain: saved.https_domain || '',
      });
      if (!result.stdout.includes('---DEMENTIA_MIDNIGHT_UPDATED---')) {
        throw new HttpError(502, 'Скрипт не подтвердил обновление Midnight Protocol');
      }
      events.log('info', 'midnight.updated', `Образ Midnight Protocol обновлён на ноде «${server.name}»`, { kind: 'server', id });
      const statusResult = await runScript(server, 'status', { webPort: saved.web_port });
      const parsed = parseStatus(statusResult.stdout, server, readInstance(id));
      writeInstance(id, {
        web_port: parsed.web_port,
        https_enabled: parsed.https_enabled,
        https_domain: parsed.https_domain,
        https_port: parsed.https_port,
        https_mode: parsed.https_mode,
      });
      return parsed;
    });
    live.notify(['servers']);
    res.json(outcome);
  }));

  router.post('/servers/:id/dns-check', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const server = loadServer(id);
    const domain = String(req.body?.domain ?? '').trim().toLowerCase();
    if (!DOMAIN_RE.test(domain)) {
      throw new HttpError(400, 'Укажите корректный домен (например, midnight.example.com)');
    }
    const report = { domain, expected_ip: server.host, resolved_ips: [], match: false, error: null };
    try {
      report.resolved_ips = await dns.resolve4(domain);
      report.match = report.resolved_ips.includes(server.host);
    } catch (error) {
      report.error = error?.code === 'ENOTFOUND' || error?.code === 'ENODATA'
        ? 'A-запись для домена не найдена'
        : `Ошибка DNS-запроса: ${error?.code || error?.message || 'неизвестная'}`;
    }
    res.json(report);
  }));

  router.post('/servers/:id/https', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const domain = String(req.body?.domain ?? '').trim().toLowerCase();
    if (!DOMAIN_RE.test(domain)) {
      throw new HttpError(400, 'Укажите корректный домен (например, midnight.example.com)');
    }
    const rawMode = req.body?.mode;
    if (rawMode !== undefined && rawMode !== 'dns' && rawMode !== 'alpn') {
      throw new HttpError(400, 'Режим HTTPS должен быть dns или alpn');
    }
    const panelCfToken = readPanelCfToken();
    const mode = rawMode || (panelCfToken ? 'dns' : 'alpn');
    let cfToken = '';
    if (mode === 'dns') {
      const bodyToken = String(req.body?.cf_token ?? '').trim();
      cfToken = bodyToken || panelCfToken || '';
      if (!cfToken) {
        throw new HttpError(400, 'Укажите API-токен Cloudflare (Zone:DNS:Edit, Zone:Read) или сохраните его в настройках панели');
      }
      if (!/^[A-Za-z0-9_-]{20,100}$/.test(cfToken)) {
        throw new HttpError(400, 'Токен Cloudflare имеет некорректный формат. Убедитесь, что это API Token (Zone:DNS:Edit, Zone:Read), а не Global API Key или Secret Key Cloudflare R2');
      }
    }
    let httpsPort = 'auto';
    if (mode === 'alpn') {
      httpsPort = '443';
    } else if (req.body?.https_port !== undefined && req.body?.https_port !== null && req.body?.https_port !== '' && req.body?.https_port !== 'auto') {
      const num = Number(req.body.https_port);
      if (!Number.isInteger(num) || num < 1 || num > 65535) {
        throw new HttpError(400, 'HTTPS-порт должен быть числом от 1 до 65535 или auto');
      }
      httpsPort = String(num);
    }
    const outcome = await runForServer(id, async (server) => {
      const saved = readInstance(id);
      if (!saved) throw new HttpError(404, 'Midnight Protocol не установлен на этой ноде');
      if (mode === 'alpn') {
        assertPortsFree(server, [443], 'для HTTPS (TLS-ALPN-01)');
      } else if (httpsPort !== 'auto') {
        assertPortsFree(server, [Number(httpsPort)], 'для HTTPS');
      }
      let excludePorts = '';
      if (typeof ctx.getUsedPorts === 'function') {
        const used = ctx.getUsedPorts(server);
        if (used && typeof used[Symbol.iterator] === 'function') {
          excludePorts = [...used].filter((p) => Number.isInteger(p)).join(',');
        }
      }
      const token = decryptToken(saved) || ensureToken(id);
      const result = await runScript(server, 'enable_https', {
        webPort: saved.web_port,
        token,
        domain,
        httpsMode: mode,
        httpsPort,
        cfToken,
        excludePorts,
      });
      const values = parseBlock(result.stdout, HTTPS_ON_START, HTTPS_ON_END);
      if (!values) throw new HttpError(502, 'Скрипт не подтвердил переход Midnight Protocol на HTTPS');
      const finalPort = Number(values.get('https_port')) || 443;
      const finalMode = values.get('https_mode') === 'dns' ? 'dns' : 'alpn';
      writeInstance(id, {
        https_enabled: true,
        https_domain: domain,
        https_port: finalPort,
        https_mode: finalMode,
      });
      events.log('info', 'midnight.https_on', `Midnight Protocol на ноде «${server.name}» переведён на HTTPS (${domain}:${finalPort}, режим ${finalMode})`, {
        kind: 'server',
        id,
      });
      const statusResult = await runScript(server, 'status', { webPort: saved.web_port });
      return parseStatus(statusResult.stdout, server, readInstance(id));
    });
    live.notify(['servers']);
    res.json(outcome);
  }));

  router.delete('/servers/:id/https', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const outcome = await runForServer(id, async (server) => {
      const saved = readInstance(id);
      if (!saved) throw new HttpError(404, 'Midnight Protocol не установлен на этой ноде');
      if (!saved.https_enabled) throw new HttpError(400, 'HTTPS не включён для этой ноды');
      assertPortsFree(server, [saved.web_port], 'Midnight Protocol');
      const token = decryptToken(saved) || ensureToken(id);
      const result = await runScript(server, 'disable_https', { webPort: saved.web_port, token });
      if (!result.stdout.includes('---DEMENTIA_MIDNIGHT_HTTPS_OFF---')) {
        throw new HttpError(502, 'Скрипт не подтвердил возврат Midnight Protocol на HTTP');
      }
      writeInstance(id, { https_enabled: false, https_domain: '' });
      events.log('info', 'midnight.https_off', `Midnight Protocol на ноде «${server.name}» возвращён на HTTP (порт ${saved.web_port})`, {
        kind: 'server',
        id,
      });
      const statusResult = await runScript(server, 'status', { webPort: saved.web_port });
      return parseStatus(statusResult.stdout, server, readInstance(id));
    });
    live.notify(['servers']);
    res.json(outcome);
  }));

  router.delete('/servers/:id', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    await runForServer(id, async (server) => {
      await removeMidnight(id, server);
    });
    live.notify(['servers']);
    res.json({ success: true });
  }));

  if (typeof ctx.registerNodeTeardown === 'function') {
    ctx.registerNodeTeardown(async (server) => {
      const serverId = Number(server?.id);
      if (!Number.isInteger(serverId) || serverId <= 0) return;
      if (deletingNodes.has(serverId)) throw new HttpError(409, 'Удаление ноды уже выполняется');
      deletingNodes.add(serverId);
      try {
        await ssh.runExclusive(serverId, async () => {
          ensureNotMigrating();
          const fresh = loadServer(serverId);
          if (!readInstance(serverId)) return;
          await removeMidnight(serverId, fresh);
        });
      } finally {
        deletingNodes.delete(serverId);
      }
    });
  }

  if (typeof ctx.registerReservedPorts === 'function') {
    ctx.registerReservedPorts((server) => {
      const serverId = Number(server?.id);
      if (!Number.isInteger(serverId) || serverId <= 0) return [];
      const row = readInstance(serverId);
      if (!row) return [];
      return row.https_enabled ? [Number(row.https_port) || 443] : [row.web_port];
    });
  }

  if (typeof ctx.registerUninstallBlocker === 'function') {
    ctx.registerUninstallBlocker(() => db.prepare(`
      SELECT s.id AS serverId, s.name AS name
      FROM plugin_midnight_instances i
      JOIN servers s ON s.id = i.server_id
      WHERE s.remote_panel_id IS NULL
      ORDER BY s.id ASC
    `).all().map((row) => ({ serverId: row.serverId, name: row.name })));
  }

  if (typeof ctx.registerNodeBadges === 'function') {
    ctx.registerNodeBadges((server) => {
      const serverId = Number(server?.id);
      return Number.isInteger(serverId) && serverId > 0 && readInstance(serverId) ? ['Midnight Protocol'] : [];
    });
  }
}
