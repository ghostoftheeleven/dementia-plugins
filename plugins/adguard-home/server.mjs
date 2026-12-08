import { isIP } from 'node:net';

/**
 * AdGuard Home — самодостаточный серверный ESM-модуль плагина для Dementia Panel Runtime v2.
 * Монтируется на /api/p/adguard-home и целиком управляет установкой, статистикой и защитой
 * AdGuard Home на локальных нодах по SSH.
 */

const DNS_PORT = 53;
const DEFAULT_ALLOWED_CLIENTS = Object.freeze([
  '127.0.0.0/8',
  '10.0.0.0/8',
  '172.16.0.0/12',
  '192.168.0.0/16',
  '::1',
  'fc00::/7',
]);
const DEFAULT_WEB_PORT = 8084;
const MIN_WEB_PORT = 1024;
const MAX_WEB_PORT = 65535;
const STATUS_START = '---DEMENTIA_ADGUARD_STATUS---';
const STATUS_END = '---END_DEMENTIA_ADGUARD_STATUS---';
const INSTALL_START = '---DEMENTIA_ADGUARD_OK---';
const INSTALL_END = '---END_DEMENTIA_ADGUARD_OK---';

const DEPLOY_SCRIPT = [
  "#!/bin/bash",
  "set -euo pipefail",
  "umask 077",
  "",
  "MODE=\"${ADGUARD_MODE:-}\"",
  "WEB_PORT=\"${ADGUARD_WEB_PORT:-8084}\"",
  "WEB_BIND_LOCAL=\"${ADGUARD_WEB_BIND_LOCAL:-}\"",
  "PROTECTION_TARGET=\"${ADGUARD_PROTECTION:-}\"",
  "ACCESS_JSON_B64=\"${ADGUARD_ACCESS_JSON_B64:-}\"",
  "AGH_DIR=/opt/dementia-adguard-home",
  "CONF_DIR=\"$AGH_DIR/conf\"",
  "WORK_DIR=\"$AGH_DIR/work\"",
  "IMAGE=adguard/adguardhome:latest",
  "CONTAINER=dementia-adguard-home",
  "LABEL_KEY=io.dementia-panel.managed",
  "LABEL_VALUE=adguard-home",
  "MARKER=\"$AGH_DIR/dementia.env\"",
  "SECRET_FILE=\"$AGH_DIR/admin.secret\"",
  "STATE_FILE=\"$AGH_DIR/system-state\"",
  "RESOLVED_DROPIN=/etc/systemd/resolved.conf.d/dementia-adguard-home.conf",
  "STATUS_START='---DEMENTIA_ADGUARD_STATUS---'",
  "STATUS_END='---END_DEMENTIA_ADGUARD_STATUS---'",
  "INSTALL_START='---DEMENTIA_ADGUARD_OK---'",
  "INSTALL_END='---END_DEMENTIA_ADGUARD_OK---'",
  "BACKUP=\"${CONTAINER}.rollback-$$\"",
  "PREVIOUS_RUNNING=0",
  "HAD_PREVIOUS_CONTAINER=0",
  "PRESERVE_DATA=0",
  "INSTALL_ACTIVE=0",
  "REPLACEMENT_STARTED=0",
  "DATA_TOUCHED=0",
  "FIREWALL_TOUCHED=0",
  "RESOLVED_TOUCHED=0",
  "",
  "if [ \"$EUID\" -ne 0 ]; then",
  "  echo \"Ошибка: скрипт должен выполняться с правами root (sudo)!\" >&2",
  "  exit 1",
  "fi",
  "",
  "case \"$MODE\" in",
  "  install|status|protection|access|remove) ;;",
  "  *) echo \"Ошибка: неизвестная операция AdGuard Home\" >&2; exit 1 ;;",
  "esac",
  "",
  "if ! [[ \"$WEB_PORT\" =~ ^[0-9]+$ ]] || [ \"$WEB_PORT\" -lt 1024 ] || [ \"$WEB_PORT\" -gt 65535 ]; then",
  "  echo \"Ошибка: некорректный порт веб-интерфейса AdGuard Home.\" >&2",
  "  exit 1",
  "fi",
  "case \"$WEB_BIND_LOCAL\" in",
  "  \"\"|0|1) ;;",
  "  *) echo \"Ошибка: ADGUARD_WEB_BIND_LOCAL должен быть 0 или 1.\" >&2; exit 1 ;;",
  "esac",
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
  "  docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' \"$CONTAINER\" 2>/dev/null | head -n 1 || true",
  "}",
  "",
  "check_container_name() {",
  "  if container_exists \"$CONTAINER\" && ! container_managed \"$CONTAINER\"; then",
  "    echo \"Ошибка: контейнер $CONTAINER существует, но не принадлежит панели.\" >&2",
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
  "configured_web_port() {",
  "  local port=''",
  "  if [ -f \"$MARKER\" ] && grep -Fxq 'managed_by=dementia-panel-adguard-home' \"$MARKER\"; then",
  "    port=$(sed -n 's/^web_port=//p' \"$MARKER\" 2>/dev/null | head -n 1 || true)",
  "  fi",
  "  if [[ \"$port\" =~ ^[0-9]+$ ]]; then printf '%s' \"$port\"; else printf '%s' \"$WEB_PORT\"; fi",
  "}",
  "",
  "configured_web_bind_local() {",
  "  local bind_local=''",
  "  if [ -f \"$MARKER\" ] && grep -Fxq 'managed_by=dementia-panel-adguard-home' \"$MARKER\"; then",
  "    bind_local=$(sed -n 's/^web_bind_local=//p' \"$MARKER\" 2>/dev/null | head -n 1 || true)",
  "  fi",
  "  if [ \"$bind_local\" = 1 ]; then printf '1'; else printf '0'; fi",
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
  "udp_port_listening() {",
  "  local port=\"$1\"",
  "  if command -v ss >/dev/null 2>&1; then",
  "    ss -H -lun 2>/dev/null | awk -v port=\"$port\" '$4 ~ (\":\" port \"$\") { found=1 } END { exit !found }'",
  "  elif command -v netstat >/dev/null 2>&1; then",
  "    netstat -lun 2>/dev/null | awk -v port=\"$port\" '$4 ~ (\":\" port \"$\") { found=1 } END { exit !found }'",
  "  else",
  "    echo \"Ошибка: для проверки портов нужен ss или netstat.\" >&2",
  "    return 2",
  "  fi",
  "}",
  "",
  "port53_non_stub_busy() {",
  "  if command -v ss >/dev/null 2>&1; then",
  "    ss -H -ltun 2>/dev/null | awk '$5 ~ /:53$/ && $5 !~ /^127\\.0\\.0\\.53(:|%[^:]*):53$/ && $5 !~ /^127\\.0\\.0\\.54(:|%[^:]*):53$/ { found=1 } END { exit !found }'",
  "  elif command -v netstat >/dev/null 2>&1; then",
  "    netstat -lntu 2>/dev/null | awk '$4 ~ /:53$/ && $4 != \"127.0.0.53:53\" && $4 != \"127.0.0.54:53\" { found=1 } END { exit !found }'",
  "  else",
  "    return 1",
  "  fi",
  "}",
  "",
  "port53_stub_busy() {",
  "  if command -v ss >/dev/null 2>&1; then",
  "    ss -H -ltun 2>/dev/null | awk '$5 ~ /^127\\.0\\.0\\.5[34](:|%[^:]*):53$/ { found=1 } END { exit !found }'",
  "  elif command -v netstat >/dev/null 2>&1; then",
  "    netstat -lntu 2>/dev/null | awk '$4 == \"127.0.0.53:53\" || $4 == \"127.0.0.54:53\" { found=1 } END { exit !found }'",
  "  else",
  "    return 1",
  "  fi",
  "}",
  "",
  "disable_resolved_stub() {",
  "  if ! port53_stub_busy; then",
  "    return 0",
  "  fi",
  "  if ! command -v systemctl >/dev/null 2>&1 || ! systemctl is-active --quiet systemd-resolved 2>/dev/null; then",
  "    echo \"Ошибка: порт 53 на 127.0.0.53 занят, но служба systemd-resolved не найдена.\" >&2",
  "    exit 1",
  "  fi",
  "  mkdir -p /etc/systemd/resolved.conf.d",
  "  if [ \"$(state_value resolved_stub_disabled)\" != 1 ]; then",
  "    if [ -L /etc/resolv.conf ]; then",
  "      set_state resolv_type symlink",
  "      set_state resolv_target \"$(readlink /etc/resolv.conf)\"",
  "    elif [ -f /etc/resolv.conf ]; then",
  "      set_state resolv_type file",
  "      cp -a /etc/resolv.conf \"$AGH_DIR/resolv.conf.bak\"",
  "      chmod 600 \"$AGH_DIR/resolv.conf.bak\"",
  "    else",
  "      set_state resolv_type none",
  "    fi",
  "  fi",
  "  printf '[Resolve]\\nDNS=1.1.1.1 8.8.8.8\\nDNSStubListener=no\\n' > \"$RESOLVED_DROPIN\"",
  "  chmod 644 \"$RESOLVED_DROPIN\"",
  "  if [ -f /run/systemd/resolve/resolv.conf ]; then",
  "    ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf",
  "  elif grep -q '127\\.0\\.0\\.53' /etc/resolv.conf 2>/dev/null; then",
  "    printf 'nameserver 1.1.1.1\\nnameserver 8.8.8.8\\n' > /etc/resolv.conf",
  "  fi",
  "  set_state resolved_stub_disabled 1",
  "  RESOLVED_TOUCHED=1",
  "  systemctl restart systemd-resolved",
  "  for _ in $(seq 1 10); do",
  "    if ! port53_stub_busy; then return 0; fi",
  "    sleep 0.5",
  "  done",
  "  echo \"Ошибка: не удалось освободить порт 53 от systemd-resolved.\" >&2",
  "  exit 1",
  "}",
  "",
  "restore_resolved_stub() {",
  "  if [ \"$(state_value resolved_stub_disabled)\" != 1 ]; then",
  "    return 0",
  "  fi",
  "  rm -f \"$RESOLVED_DROPIN\"",
  "  local rtype rtarget",
  "  rtype=$(state_value resolv_type)",
  "  rtarget=$(state_value resolv_target)",
  "  if [ \"$rtype\" = symlink ] && [ -n \"$rtarget\" ]; then",
  "    ln -sfn \"$rtarget\" /etc/resolv.conf || true",
  "  elif [ \"$rtype\" = file ] && [ -f \"$AGH_DIR/resolv.conf.bak\" ]; then",
  "    cp -a \"$AGH_DIR/resolv.conf.bak\" /etc/resolv.conf || true",
  "  fi",
  "  if command -v systemctl >/dev/null 2>&1; then",
  "    systemctl restart systemd-resolved >/dev/null 2>&1 || true",
  "  fi",
  "  set_state resolved_stub_disabled 0",
  "}",
  "",
  "open_firewall() {",
  "  local web_port=\"$1\" bind_local=\"${2:-0}\"",
  "  if command -v ufw >/dev/null 2>&1; then",
  "    if ! ufw status 2>/dev/null | awk 'NR > 2 {print $1}' | grep -Fxq '53/tcp'; then",
  "      ufw allow 53/tcp >/dev/null",
  "      set_state ufw_dns_tcp 1",
  "    fi",
  "    if ! ufw status 2>/dev/null | awk 'NR > 2 {print $1}' | grep -Fxq '53/udp'; then",
  "      ufw allow 53/udp >/dev/null",
  "      set_state ufw_dns_udp 1",
  "    fi",
  "    if [ \"$bind_local\" != 1 ] && ! ufw status 2>/dev/null | awk 'NR > 2 {print $1}' | grep -Fxq \"${web_port}/tcp\"; then",
  "      ufw allow \"${web_port}/tcp\" >/dev/null",
  "      set_state ufw_web_port \"$web_port\"",
  "    fi",
  "  fi",
  "  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then",
  "    if ! firewall-cmd --permanent --query-port=53/tcp >/dev/null 2>&1; then",
  "      firewall-cmd --permanent --add-port=53/tcp >/dev/null",
  "      set_state fw_dns_tcp 1",
  "    fi",
  "    if ! firewall-cmd --permanent --query-port=53/udp >/dev/null 2>&1; then",
  "      firewall-cmd --permanent --add-port=53/udp >/dev/null",
  "      set_state fw_dns_udp 1",
  "    fi",
  "    if [ \"$bind_local\" != 1 ] && ! firewall-cmd --permanent --query-port=\"${web_port}/tcp\" >/dev/null 2>&1; then",
  "      firewall-cmd --permanent --add-port=\"${web_port}/tcp\" >/dev/null",
  "      set_state fw_web_port \"$web_port\"",
  "    fi",
  "    firewall-cmd --reload >/dev/null",
  "  fi",
  "}",
  "",
  "close_firewall() {",
  "  local ufw_web fw_web",
  "  ufw_web=$(state_value ufw_web_port)",
  "  fw_web=$(state_value fw_web_port)",
  "  if command -v ufw >/dev/null 2>&1; then",
  "    if [ \"$(state_value ufw_dns_tcp)\" = 1 ]; then ufw --force delete allow 53/tcp >/dev/null 2>&1 || true; fi",
  "    if [ \"$(state_value ufw_dns_udp)\" = 1 ]; then ufw --force delete allow 53/udp >/dev/null 2>&1 || true; fi",
  "    if [[ \"$ufw_web\" =~ ^[0-9]+$ ]]; then ufw --force delete allow \"${ufw_web}/tcp\" >/dev/null 2>&1 || true; fi",
  "  fi",
  "  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then",
  "    if [ \"$(state_value fw_dns_tcp)\" = 1 ]; then firewall-cmd --permanent --remove-port=53/tcp >/dev/null 2>&1 || true; fi",
  "    if [ \"$(state_value fw_dns_udp)\" = 1 ]; then firewall-cmd --permanent --remove-port=53/udp >/dev/null 2>&1 || true; fi",
  "    if [[ \"$fw_web\" =~ ^[0-9]+$ ]]; then firewall-cmd --permanent --remove-port=\"${fw_web}/tcp\" >/dev/null 2>&1 || true; fi",
  "    firewall-cmd --reload >/dev/null 2>&1 || true",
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
  "ensure_curl() {",
  "  if command -v curl >/dev/null 2>&1; then return 0; fi",
  "  if command -v apt-get >/dev/null 2>&1; then",
  "    apt-get update -y </dev/null >/dev/null",
  "    apt-get install -y curl </dev/null >/dev/null",
  "  elif command -v dnf >/dev/null 2>&1; then",
  "    dnf install -y curl </dev/null >/dev/null",
  "  elif command -v yum >/dev/null 2>&1; then",
  "    yum install -y curl </dev/null >/dev/null",
  "  fi",
  "  command -v curl >/dev/null 2>&1 || { echo \"Ошибка: для настройки AdGuard Home нужен curl.\" >&2; exit 1; }",
  "}",
  "",
  "generate_password() {",
  "  local pass=''",
  "  if command -v openssl >/dev/null 2>&1; then",
  "    pass=$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | head -c 20)",
  "  else",
  "    pass=$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 20 || true)",
  "  fi",
  "  if [ \"${#pass}\" -lt 16 ]; then",
  "    echo \"Ошибка: не удалось сгенерировать пароль администратора.\" >&2",
  "    exit 1",
  "  fi",
  "  printf '%s' \"$pass\"",
  "}",
  "",
  "api_request() {",
  "  local method=\"$1\" url=\"$2\" body=\"${3:-}\" secret=''",
  "  if [ ! -s \"$SECRET_FILE\" ]; then return 1; fi",
  "  secret=$(tr -d '\\r\\n' < \"$SECRET_FILE\")",
  "  if [ -n \"$body\" ]; then",
  "    printf 'user = \"admin:%s\"\\n' \"$secret\" | curl -fsS --max-time 8 -K - -X \"$method\" -H 'Content-Type: application/json' -d \"$body\" \"$url\"",
  "  else",
  "    printf 'user = \"admin:%s\"\\n' \"$secret\" | curl -fsS --max-time 8 -K - -X \"$method\" \"$url\"",
  "  fi",
  "}",
  "",
  "apply_access_config() {",
  "  local cur_port=\"$1\" payload='' cip=''",
  "  [ -n \"$ACCESS_JSON_B64\" ] || return 0",
  "  if ! payload=$(printf '%s' \"$ACCESS_JSON_B64\" | base64 -d 2>/dev/null) || [ -z \"$payload\" ]; then",
  "    echo \"Ошибка: не удалось декодировать настройки доступа AdGuard Home.\" >&2",
  "    exit 1",
  "  fi",
  "  cip=$(container_ip)",
  "  if [ -z \"$cip\" ]; then",
  "    echo \"Ошибка: не удалось определить IP контейнера AdGuard Home.\" >&2",
  "    exit 1",
  "  fi",
  "  for _ in $(seq 1 15); do",
  "    if api_request POST \"http://${cip}:${cur_port}/control/access/set\" \"$payload\" >/dev/null 2>&1; then",
  "      return 0",
  "    fi",
  "    sleep 1",
  "  done",
  "  echo \"Ошибка: AdGuard Home отклонил список allowed_clients.\" >&2",
  "  exit 1",
  "}",
  "",
  "close_web_firewall() {",
  "  local ufw_web fw_web reload_firewalld=0",
  "  ufw_web=$(state_value ufw_web_port)",
  "  fw_web=$(state_value fw_web_port)",
  "  if command -v ufw >/dev/null 2>&1; then",
  "    if [[ \"$ufw_web\" =~ ^[0-9]+$ ]]; then ufw --force delete allow \"${ufw_web}/tcp\" >/dev/null 2>&1 || true; fi",
  "  fi",
  "  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then",
  "    if [[ \"$fw_web\" =~ ^[0-9]+$ ]]; then",
  "      firewall-cmd --permanent --remove-port=\"${fw_web}/tcp\" >/dev/null 2>&1 || true",
  "      reload_firewalld=1",
  "    fi",
  "    if [ \"$reload_firewalld\" = 1 ]; then firewall-cmd --reload >/dev/null 2>&1 || true; fi",
  "  fi",
  "}",
  "",
  "restore_previous_container() {",
  "  if container_exists \"$BACKUP\"; then docker rename \"$BACKUP\" \"$CONTAINER\" >/dev/null 2>&1 || true; fi",
  "  if [ \"$PREVIOUS_RUNNING\" = 1 ] && container_exists \"$CONTAINER\"; then docker start \"$CONTAINER\" >/dev/null 2>&1 || true; fi",
  "}",
  "",
  "cleanup_install() {",
  "  local result=$?",
  "  trap - EXIT",
  "  if [ \"$INSTALL_ACTIVE\" = 1 ] && [ \"$result\" -ne 0 ]; then",
  "    if [ \"$REPLACEMENT_STARTED\" = 1 ] && container_exists \"$CONTAINER\" && container_managed \"$CONTAINER\"; then",
  "      docker rm -f \"$CONTAINER\" >/dev/null 2>&1 || true",
  "    fi",
  "    restore_previous_container",
  "    if [ \"$FIREWALL_TOUCHED\" = 1 ] && [ \"$HAD_PREVIOUS_CONTAINER\" = 0 ]; then close_firewall; fi",
  "    if [ \"$RESOLVED_TOUCHED\" = 1 ] && [ \"$HAD_PREVIOUS_CONTAINER\" = 0 ]; then restore_resolved_stub; fi",
  "    if [ \"$DATA_TOUCHED\" = 1 ] && [ \"$PRESERVE_DATA\" = 0 ]; then rm -rf \"$AGH_DIR\"; fi",
  "  fi",
  "  exit \"$result\"",
  "}",
  "",
  "case \"$MODE\" in",
  "  install)",
  "    if [ -e \"$AGH_DIR\" ] && { [ ! -f \"$MARKER\" ] || ! grep -Fxq 'managed_by=dementia-panel-adguard-home' \"$MARKER\"; }; then",
  "      echo \"Ошибка: каталог $AGH_DIR существует, но не принадлежит панели.\" >&2",
  "      exit 1",
  "    fi",
  "    if command -v docker >/dev/null 2>&1; then check_container_name; fi",
  "    ensure_docker",
  "    ensure_curl",
  "    check_container_name",
  "    if ! command -v ss >/dev/null 2>&1 && ! command -v netstat >/dev/null 2>&1; then",
  "      echo \"Ошибка: для проверки портов нужен ss или netstat.\" >&2",
  "      exit 1",
  "    fi",
  "    echo \"Загрузка официального образа AdGuard Home...\"",
  "    if command -v timeout >/dev/null 2>&1; then",
  "      timeout -s TERM -k 30 1080 docker pull \"$IMAGE\"",
  "    else",
  "      docker pull \"$IMAGE\"",
  "    fi",
  "",
  "    if [ -f \"$MARKER\" ] && grep -Fxq 'managed_by=dementia-panel-adguard-home' \"$MARKER\" && [ -s \"$CONF_DIR/AdGuardHome.yaml\" ]; then",
  "      PRESERVE_DATA=1",
  "      WEB_PORT=$(configured_web_port)",
  "    fi",
  "    if [ -z \"$WEB_BIND_LOCAL\" ]; then WEB_BIND_LOCAL=$(configured_web_bind_local); fi",
  "    if container_exists \"$CONTAINER\"; then HAD_PREVIOUS_CONTAINER=1; fi",
  "    if container_managed \"$CONTAINER\" && container_running \"$CONTAINER\"; then PREVIOUS_RUNNING=1; fi",
  "    INSTALL_ACTIVE=1",
  "    trap cleanup_install EXIT",
  "",
  "    if [ \"$PREVIOUS_RUNNING\" = 1 ]; then docker stop \"$CONTAINER\" >/dev/null; fi",
  "    if port53_non_stub_busy; then",
  "      echo \"Ошибка: порт 53 уже занят другим сервисом на ноде.\" >&2",
  "      exit 1",
  "    fi",
  "    if tcp_port_listening \"$WEB_PORT\"; then",
  "      echo \"Ошибка: TCP-порт $WEB_PORT уже занят на ноде.\" >&2",
  "      exit 1",
  "    fi",
  "",
  "    if container_exists \"$CONTAINER\"; then docker rename \"$CONTAINER\" \"$BACKUP\" >/dev/null; fi",
  "    REPLACEMENT_STARTED=1",
  "",
  "    DATA_TOUCHED=1",
  "    mkdir -p \"$CONF_DIR\" \"$WORK_DIR\"",
  "    chmod 700 \"$AGH_DIR\"",
  "    [ -f \"$STATE_FILE\" ] || : > \"$STATE_FILE\"",
  "    chmod 600 \"$STATE_FILE\"",
  "    disable_resolved_stub",
  "    if tcp_port_listening 53 || udp_port_listening 53; then",
  "      echo \"Ошибка: порт 53 остаётся занят на ноде.\" >&2",
  "      exit 1",
  "    fi",
  "",
  "    printf 'managed_by=dementia-panel-adguard-home\\nimage=%s\\nweb_port=%s\\nweb_bind_local=%s\\n' \"$IMAGE\" \"$WEB_PORT\" \"$WEB_BIND_LOCAL\" > \"$MARKER.new\"",
  "    chmod 600 \"$MARKER.new\"",
  "    mv -f \"$MARKER.new\" \"$MARKER\"",
  "",
  "    FIREWALL_TOUCHED=1",
  "    open_firewall \"$WEB_PORT\" \"$WEB_BIND_LOCAL\"",
  "",
  "    WEB_PUBLISH_ARGS=(-p \"${WEB_PORT}:${WEB_PORT}/tcp\")",
  "    if [ \"$WEB_BIND_LOCAL\" = 1 ]; then",
  "      WEB_PUBLISH_ARGS=(-p \"127.0.0.1:${WEB_PORT}:${WEB_PORT}/tcp\")",
  "    fi",
  "",
  "    docker run -d --name \"$CONTAINER\" \\",
  "      --label \"$LABEL_KEY=$LABEL_VALUE\" \\",
  "      --restart unless-stopped \\",
  "      -p 53:53/tcp -p 53:53/udp \\",
  "      \"${WEB_PUBLISH_ARGS[@]}\" \\",
  "      -v \"$WORK_DIR:/opt/adguardhome/work\" \\",
  "      -v \"$CONF_DIR:/opt/adguardhome/conf\" \\",
  "      \"$IMAGE\" >/dev/null",
  "",
  "    CREATED_PASS=''",
  "    if [ \"$PRESERVE_DATA\" = 0 ]; then",
  "      CREATED_PASS=$(generate_password)",
  "      printf '%s\\n' \"$CREATED_PASS\" > \"$SECRET_FILE\"",
  "      chmod 600 \"$SECRET_FILE\"",
  "      SETUP_OK=0",
  "      for _ in $(seq 1 30); do",
  "        CIP=$(container_ip)",
  "        if [ -n \"$CIP\" ] && curl -fsS --max-time 3 \"http://${CIP}:3000/control/install/get_addresses\" >/dev/null 2>&1; then",
  "          PAYLOAD=$(printf '{\"web\":{\"ip\":\"0.0.0.0\",\"port\":%s,\"status\":\"\",\"can_autofix\":false},\"dns\":{\"ip\":\"0.0.0.0\",\"port\":53,\"status\":\"\",\"can_autofix\":false},\"username\":\"admin\",\"password\":\"%s\"}' \"$WEB_PORT\" \"$CREATED_PASS\")",
  "          if printf '%s' \"$PAYLOAD\" | curl -fsS --max-time 15 -X POST -H 'Content-Type: application/json' --data-binary @- \"http://${CIP}:3000/control/install/configure\" >/dev/null 2>&1; then",
  "            SETUP_OK=1",
  "            break",
  "          fi",
  "        fi",
  "        sleep 1",
  "      done",
  "      if [ \"$SETUP_OK\" != 1 ]; then",
  "        echo \"Ошибка: не удалось выполнить первичную настройку AdGuard Home.\" >&2",
  "        docker logs --tail 30 \"$CONTAINER\" >&2 || true",
  "        exit 1",
  "      fi",
  "    fi",
  "",
  "    READY=0",
  "    for _ in $(seq 1 30); do",
  "      CIP=$(container_ip)",
  "      if container_running \"$CONTAINER\" && [ -n \"$CIP\" ] && tcp_port_listening 53 && udp_port_listening 53 && tcp_port_listening \"$WEB_PORT\"; then",
  "        if curl -fsS --max-time 3 -o /dev/null \"http://${CIP}:${WEB_PORT}/login.html\" 2>/dev/null || api_request GET \"http://${CIP}:${WEB_PORT}/control/status\" >/dev/null 2>&1; then",
  "          READY=1",
  "          break",
  "        fi",
  "      fi",
  "      sleep 1",
  "    done",
  "    if [ \"$READY\" != 1 ]; then",
  "      echo \"Ошибка: AdGuard Home не запустился или не слушает нужные порты.\" >&2",
  "      docker logs --tail 30 \"$CONTAINER\" >&2 || true",
  "      exit 1",
  "    fi",
  "",
  "    apply_access_config \"$WEB_PORT\"",
  "",
  "    if [ \"$WEB_BIND_LOCAL\" = 1 ]; then close_web_firewall; fi",
  "",
  "    if container_exists \"$BACKUP\"; then docker rm \"$BACKUP\" >/dev/null; fi",
  "    INSTALL_ACTIVE=0",
  "    printf '%s\\n' \"$INSTALL_START\"",
  "    printf 'web_port=%s\\n' \"$WEB_PORT\"",
  "    printf 'web_bind_local=%s\\n' \"$WEB_BIND_LOCAL\"",
  "    printf 'username=admin\\n'",
  "    if [ -n \"$CREATED_PASS\" ]; then",
  "      printf 'password=%s\\n' \"$CREATED_PASS\"",
  "    elif [ -s \"$SECRET_FILE\" ]; then",
  "      printf 'password=%s\\n' \"$(tr -d '\\r\\n' < \"$SECRET_FILE\")\"",
  "    else",
  "      printf 'password=-\\n'",
  "    fi",
  "    printf '%s\\n' \"$INSTALL_END\"",
  "    ;;",
  "  status)",
  "    if ! command -v docker >/dev/null 2>&1; then",
  "      printf '%s\\n' \"$STATUS_START\" 'container=missing' \"web_port=$(configured_web_port)\" 'status_json=' 'stats_json=' \"$STATUS_END\"",
  "      exit 0",
  "    fi",
  "    docker info >/dev/null 2>&1 || { echo \"Ошибка: Docker не запущен на ноде.\" >&2; exit 1; }",
  "    check_container_name",
  "    CUR_PORT=$(configured_web_port)",
  "    CUR_BIND_LOCAL=$(configured_web_bind_local)",
  "    if container_managed \"$CONTAINER\"; then",
  "      if container_running \"$CONTAINER\"; then state=running; else state=stopped; fi",
  "    else",
  "      state=missing",
  "    fi",
  "    STATUS_JSON=''",
  "    STATS_JSON=''",
  "    ACCESS_JSON=''",
  "    if [ \"$state\" = running ] && command -v curl >/dev/null 2>&1; then",
  "      CIP=$(container_ip)",
  "      if [ -n \"$CIP\" ]; then",
  "        STATUS_JSON=$(api_request GET \"http://${CIP}:${CUR_PORT}/control/status\" 2>/dev/null | tr -d '\\r\\n' || true)",
  "        STATS_JSON=$(api_request GET \"http://${CIP}:${CUR_PORT}/control/stats\" 2>/dev/null | tr -d '\\r\\n' || true)",
  "        ACCESS_JSON=$(api_request GET \"http://${CIP}:${CUR_PORT}/control/access/list\" 2>/dev/null | tr -d '\\r\\n' || true)",
  "      fi",
  "    fi",
  "    printf '%s\\n' \"$STATUS_START\"",
  "    printf 'container=%s\\n' \"$state\"",
  "    printf 'web_port=%s\\n' \"$CUR_PORT\"",
  "    printf 'web_bind_local=%s\\n' \"$CUR_BIND_LOCAL\"",
  "    printf 'status_json=%s\\n' \"$STATUS_JSON\"",
  "    printf 'stats_json=%s\\n' \"$STATS_JSON\"",
  "    printf 'access_json=%s\\n' \"$ACCESS_JSON\"",
  "    printf '%s\\n' \"$STATUS_END\"",
  "    ;;",
  "  protection)",
  "    if [ \"$PROTECTION_TARGET\" != true ] && [ \"$PROTECTION_TARGET\" != false ]; then",
  "      echo \"Ошибка: укажите true или false для состояния защиты.\" >&2",
  "      exit 1",
  "    fi",
  "    docker info >/dev/null 2>&1 || { echo \"Ошибка: Docker не запущен на ноде.\" >&2; exit 1; }",
  "    check_container_name",
  "    if ! container_managed \"$CONTAINER\" || ! container_running \"$CONTAINER\"; then",
  "      echo \"Ошибка: контейнер AdGuard Home не запущен.\" >&2",
  "      exit 1",
  "    fi",
  "    CUR_PORT=$(configured_web_port)",
  "    CIP=$(container_ip)",
  "    [ -n \"$CIP\" ] || { echo \"Ошибка: не удалось определить IP контейнера AdGuard Home.\" >&2; exit 1; }",
  "    if ! api_request POST \"http://${CIP}:${CUR_PORT}/control/protection\" \"{\\\"enabled\\\":${PROTECTION_TARGET}}\" >/dev/null 2>&1; then",
  "      api_request POST \"http://${CIP}:${CUR_PORT}/control/dns_config\" \"{\\\"protection_enabled\\\":${PROTECTION_TARGET}}\" >/dev/null",
  "    fi",
  "    printf '%s\\n' '---DEMENTIA_ADGUARD_PROTECTION_OK---'",
  "    ;;",
  "  access)",
  "    if [ -z \"$ACCESS_JSON_B64\" ]; then",
  "      echo \"Ошибка: не переданы настройки доступа AdGuard Home.\" >&2",
  "      exit 1",
  "    fi",
  "    docker info >/dev/null 2>&1 || { echo \"Ошибка: Docker не запущен на ноде.\" >&2; exit 1; }",
  "    check_container_name",
  "    if ! container_managed \"$CONTAINER\" || ! container_running \"$CONTAINER\"; then",
  "      echo \"Ошибка: контейнер AdGuard Home не запущен.\" >&2",
  "      exit 1",
  "    fi",
  "    CUR_PORT=$(configured_web_port)",
  "    apply_access_config \"$CUR_PORT\"",
  "    printf '%s\\n' '---DEMENTIA_ADGUARD_ACCESS_OK---'",
  "    ;;",
  "  remove)",
  "    if command -v docker >/dev/null 2>&1; then",
  "      docker info >/dev/null 2>&1 || { echo \"Ошибка: Docker не запущен на ноде.\" >&2; exit 1; }",
  "      check_container_name",
  "      if container_managed \"$CONTAINER\"; then docker rm -f \"$CONTAINER\" >/dev/null; fi",
  "    fi",
  "    if [ -f \"$MARKER\" ] && grep -Fxq 'managed_by=dementia-panel-adguard-home' \"$MARKER\"; then",
  "      close_firewall",
  "      restore_resolved_stub",
  "      rm -rf \"$AGH_DIR\"",
  "    fi",
  "    printf '%s\\n' '---DEMENTIA_ADGUARD_REMOVED---'",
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


function isValidAllowedClientEntry(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 64) return false;
  const parts = value.split('/');
  if (parts.length > 2) return false;
  const ipVersion = isIP(parts[0]);
  if (ipVersion === 0) return false;
  if (parts.length === 1) return true;
  if (!/^\d{1,3}$/.test(parts[1])) return false;
  const prefix = Number(parts[1]);
  return prefix <= (ipVersion === 4 ? 32 : 128);
}

function normalizeAllowedClientEntries(raw) {
  if (!Array.isArray(raw) && String(raw ?? '').length > 10000) return null;
  if (Array.isArray(raw) && raw.length > 100) return null;
  const items = Array.isArray(raw) ? raw : String(raw ?? '').split(/[\s,]+/);
  const result = [];
  const seen = new Set();
  for (const item of items) {
    const value = String(item ?? '').trim();
    if (!value) continue;
    if (!isValidAllowedClientEntry(value) || result.length >= 100) return null;
    const key = value.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      result.push(value);
    }
  }
  return result;
}

function savedAllowedClients(raw) {
  if (!raw) return [];
  const parsed = safeJsonParse(raw);
  if (!Array.isArray(parsed)) return [];
  return normalizeAllowedClientEntries(parsed) ?? [];
}

function effectiveAllowedClients(customEntries) {
  const result = [];
  const seen = new Set();
  for (const value of [...DEFAULT_ALLOWED_CLIENTS, ...(customEntries ?? [])]) {
    const key = value.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      result.push(value);
    }
  }
  return result;
}

function stringArrayOrNull(value) {
  if (!Array.isArray(value)) return null;
  return value.every((item) => typeof item === 'string') ? [...value] : null;
}

function accessStringArray(value) {
  if (value === null) return [];
  return stringArrayOrNull(value);
}

function buildAccessPayload(customEntries, currentAccess) {
  const allowedClients = effectiveAllowedClients(customEntries);
  const allowedKeys = new Set(allowedClients.map((value) => value.toLowerCase()));
  const disallowedClients = (Array.isArray(currentAccess?.disallowed_clients) ? currentAccess.disallowed_clients : [])
    .filter((value) => typeof value === 'string' && !allowedKeys.has(value.toLowerCase()));
  const blockedHosts = (Array.isArray(currentAccess?.blocked_hosts) ? currentAccess.blocked_hosts : [])
    .filter((value) => typeof value === 'string');
  return JSON.stringify({
    allowed_clients: allowedClients,
    disallowed_clients: disallowedClients,
    blocked_hosts: blockedHosts,
  });
}

function safeJsonParse(raw) {
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

function webUrl(host, port, bindLocal = false) {
  return bindLocal ? `http://127.0.0.1:${port}` : `http://${formatEndpointHost(host)}:${port}`;
}

export function register(ctx) {
  const { router, db, transaction, asyncHandler, HttpError, parseId, ssh, events, live, encryptSecret, decryptSecret } = ctx;
  const deletingNodes = new Set();

  db.exec(`
    CREATE TABLE IF NOT EXISTS plugin_adguard_instances (
      server_id INTEGER PRIMARY KEY,
      web_port INTEGER NOT NULL DEFAULT 8084,
      web_bind_local INTEGER NOT NULL DEFAULT 0,
      admin_user TEXT NOT NULL DEFAULT 'admin',
      admin_password_enc TEXT,
      custom_allowed_clients TEXT NOT NULL DEFAULT '[]',
      updated_at TEXT
    )
  `);

  const instanceColumns = db.prepare('PRAGMA table_info(plugin_adguard_instances)').all();
  if (!instanceColumns.some((column) => column.name === 'custom_allowed_clients')) {
    db.exec("ALTER TABLE plugin_adguard_instances ADD COLUMN custom_allowed_clients TEXT NOT NULL DEFAULT '[]'");
  }
  if (!instanceColumns.some((column) => column.name === 'web_bind_local')) {
    db.exec('ALTER TABLE plugin_adguard_instances ADD COLUMN web_bind_local INTEGER NOT NULL DEFAULT 0');
  }

  const inTransaction = (fn) => (typeof transaction === 'function' ? transaction(fn) : fn());

  function readInstance(serverId) {
    return db.prepare(
      'SELECT server_id, web_port, web_bind_local, admin_user, admin_password_enc, custom_allowed_clients, updated_at FROM plugin_adguard_instances WHERE server_id = ?'
    ).get(serverId);
  }

  function instanceCustomClients(row) {
    return savedAllowedClients(row?.custom_allowed_clients);
  }

  function writeInstance(serverId, { installed, webPort, webBindLocal, adminUser, password, customClients }) {
    let changed = false;
    inTransaction(() => {
      const previous = readInstance(serverId);
      if (!installed) {
        if (previous) {
          db.prepare('DELETE FROM plugin_adguard_instances WHERE server_id = ?').run(serverId);
          changed = true;
        }
        return;
      }
      const nextPort = webPort ?? previous?.web_port ?? DEFAULT_WEB_PORT;
      const nextBindLocal = webBindLocal !== undefined ? (webBindLocal ? 1 : 0) : (previous?.web_bind_local ? 1 : 0);
      const nextUser = adminUser || previous?.admin_user || 'admin';
      const nextPassEnc = password ? encryptSecret(password) : (previous?.admin_password_enc ?? null);
      const nextCustom = customClients !== undefined
        ? JSON.stringify(customClients)
        : (previous?.custom_allowed_clients ?? '[]');

      if (!previous) {
        db.prepare(`
          INSERT INTO plugin_adguard_instances (server_id, web_port, web_bind_local, admin_user, admin_password_enc, custom_allowed_clients, updated_at)
          VALUES (?, ?, ?, ?, ?, ?, datetime('now'))
        `).run(serverId, nextPort, nextBindLocal, nextUser, nextPassEnc, nextCustom);
        changed = true;
      } else if (
        previous.web_port !== nextPort ||
        Number(previous.web_bind_local) !== nextBindLocal ||
        previous.admin_user !== nextUser ||
        previous.admin_password_enc !== nextPassEnc ||
        previous.custom_allowed_clients !== nextCustom
      ) {
        db.prepare(`
          UPDATE plugin_adguard_instances
          SET web_port = ?, web_bind_local = ?, admin_user = ?, admin_password_enc = ?, custom_allowed_clients = ?, updated_at = datetime('now')
          WHERE server_id = ?
        `).run(nextPort, nextBindLocal, nextUser, nextPassEnc, nextCustom, serverId);
        changed = true;
      }
    });
    return changed;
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

  function assertPortsFree(server, webPort) {
    if (typeof ctx.getUsedPorts !== 'function') return;
    const used = ctx.getUsedPorts(server);
    const conflicts = [DNS_PORT, webPort].filter((port) => used?.has?.(port));
    if (conflicts.length > 0) {
      throw new HttpError(409, `Порты AdGuard Home на ноде уже заняты другими сервисами: ${conflicts.join(', ')}`);
    }
  }

  async function runScript(server, mode, { webPort = DEFAULT_WEB_PORT, webBindLocal = false, protection = '', accessPayload = '' } = {}) {
    const credentials = ssh.getCredentials(server);
    const envParts = [
      `ADGUARD_MODE=${ssh.shellQuote(mode)}`,
      `ADGUARD_WEB_PORT=${ssh.shellQuote(String(webPort))}`,
      `ADGUARD_WEB_BIND_LOCAL=${webBindLocal ? '1' : '0'}`,
    ];
    if (protection) {
      envParts.push(`ADGUARD_PROTECTION=${ssh.shellQuote(protection)}`);
    }
    if (accessPayload) {
      envParts.push(`ADGUARD_ACCESS_JSON_B64=${ssh.shellQuote(Buffer.from(accessPayload, 'utf8').toString('base64'))}`);
    }
    const command = `${ssh.sudo(credentials)}env ${envParts.join(' ')} bash -c 'script=$(cat); exec bash -c "$script" adguard-home'`;
    let result;
    try {
      result = await ssh.executeCommand(credentials, command, {
        stdin: DEPLOY_SCRIPT,
        input: DEPLOY_SCRIPT,
        timeoutMs: mode === 'install' ? 20 * 60 * 1000 : 2 * 60 * 1000,
      });
    } catch {
      throw new HttpError(502, `Не удалось подключиться по SSH для операции AdGuard Home (${mode})`);
    }
    if (result.code !== 0) {
      const detail = result.stderr.trim().slice(0, 350);
      const verb = mode === 'install'
        ? 'установить'
        : mode === 'remove'
          ? 'удалить'
          : mode === 'protection'
            ? 'изменить состояние защиты'
            : mode === 'access'
              ? 'обновить список доступа'
              : 'проверить';
      throw new HttpError(502, `Не удалось ${verb} AdGuard Home${detail ? `: ${detail}` : ` (код ${result.code})`}`);
    }
    return result;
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

  function parseAccessConfig(output) {
    const values = parseBlock(output, STATUS_START, STATUS_END);
    const access = safeJsonParse(values?.get('access_json'));
    if (!access || typeof access !== 'object' || Array.isArray(access)) return null;
    const allowedClients = accessStringArray(access.allowed_clients);
    const disallowedClients = accessStringArray(access.disallowed_clients);
    const blockedHosts = accessStringArray(access.blocked_hosts);
    if (!allowedClients || !disallowedClients || !blockedHosts) return null;
    return {
      allowed_clients: allowedClients,
      disallowed_clients: disallowedClients,
      blocked_hosts: blockedHosts,
    };
  }

  function parseStatus(output, server, saved) {
    const values = parseBlock(output, STATUS_START, STATUS_END);
    if (!values) throw new HttpError(502, 'Скрипт не вернул состояние AdGuard Home');
    const container = values.get('container');
    if (!['running', 'stopped', 'missing'].includes(container ?? '')) {
      throw new HttpError(502, 'Скрипт вернул некорректное состояние контейнера AdGuard Home');
    }
    const webPort = parseWebPort(values.get('web_port'), saved?.web_port ?? DEFAULT_WEB_PORT) ?? DEFAULT_WEB_PORT;
    const webBindLocal = values.has('web_bind_local') ? values.get('web_bind_local') === '1' : Boolean(saved?.web_bind_local);
    const statusJson = safeJsonParse(values.get('status_json'));
    const statsJson = safeJsonParse(values.get('stats_json'));
    const accessJson = safeJsonParse(values.get('access_json'));
    const allowedClients = accessStringArray(accessJson?.allowed_clients);
    const customClients = instanceCustomClients(saved);

    const status = container === 'missing' ? 'not_installed' : container;
    const queries = typeof statsJson?.num_dns_queries === 'number' ? statsJson.num_dns_queries : null;
    const blocked = typeof statsJson?.num_blocked_filtering === 'number' ? statsJson.num_blocked_filtering : null;
    const avgMs = typeof statsJson?.avg_processing_time === 'number'
      ? Math.round(statsJson.avg_processing_time * 1000 * 10) / 10
      : null;

    return {
      status,
      container,
      web_port: webPort,
      dns_port: DNS_PORT,
      web_url: webUrl(server.host, webPort, webBindLocal),
      web_bind_local: webBindLocal,
      dns_address: isIP(server.host) !== 0 ? server.host : server.host,
      admin_user: saved?.admin_user || 'admin',
      has_password: Boolean(saved?.admin_password_enc),
      version: typeof statusJson?.version === 'string' ? statusJson.version : null,
      protection_enabled: typeof statusJson?.protection_enabled === 'boolean' ? statusJson.protection_enabled : null,
      allowed_clients: allowedClients,
      custom_allowed_clients: customClients,
      effective_allowed_clients: effectiveAllowedClients(customClients),
      access_restricted: allowedClients === null ? null : allowedClients.length > 0,
      stats: queries !== null || blocked !== null
        ? {
            queries: queries ?? 0,
            blocked: blocked ?? 0,
            blocked_percent: queries && queries > 0 ? Math.round(((blocked ?? 0) / queries) * 1000) / 10 : 0,
            avg_ms: avgMs,
          }
        : null,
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

  async function removeAdguard(serverId, server) {
    const saved = readInstance(serverId);
    const result = await runScript(server, 'remove', { webPort: saved?.web_port ?? DEFAULT_WEB_PORT, webBindLocal: Boolean(saved?.web_bind_local) });
    if (!result.stdout.includes('---DEMENTIA_ADGUARD_REMOVED---')) {
      throw new HttpError(502, 'Скрипт не подтвердил удаление AdGuard Home');
    }
    const changed = writeInstance(serverId, { installed: false });
    events.log('info', 'adguard.removed', `AdGuard Home удалён с ноды «${server.name}»`, { kind: 'server', id: serverId });
    return changed;
  }

  router.get('/servers', asyncHandler(async (_req, res) => {
    const rows = db.prepare(`
      SELECT
        s.id,
        s.name,
        s.host,
        s.status,
        i.server_id AS agh_server_id,
        i.web_port,
        i.web_bind_local,
        i.admin_user,
        i.admin_password_enc,
        i.custom_allowed_clients,
        i.updated_at AS agh_updated_at
      FROM servers s
      LEFT JOIN plugin_adguard_instances i ON i.server_id = s.id
      WHERE s.remote_panel_id IS NULL
      ORDER BY s.id ASC
    `).all();
    res.json({
      servers: rows.map((row) => {
        const installed = row.agh_server_id !== null && row.agh_server_id !== undefined;
        const port = row.web_port ?? DEFAULT_WEB_PORT;
        return {
          id: row.id,
          name: row.name,
          host: row.host,
          status: row.status,
          installed,
          web_port: port,
          dns_port: DNS_PORT,
          web_url: webUrl(row.host, port, Boolean(row.web_bind_local)),
          web_bind_local: Boolean(row.web_bind_local),
          dns_address: row.host,
          admin_user: row.admin_user || 'admin',
          has_password: Boolean(row.admin_password_enc),
          custom_allowed_clients: savedAllowedClients(row.custom_allowed_clients),
          updated_at: row.agh_updated_at ?? null,
        };
      }),
    });
  }));

  router.get('/servers/:id/status', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const outcome = await runForServer(id, async (server) => {
      const saved = readInstance(id);
      const result = await runScript(server, 'status', { webPort: saved?.web_port ?? DEFAULT_WEB_PORT });
      const parsed = parseStatus(result.stdout, server, saved);
      const changed = writeInstance(id, {
        installed: parsed.status !== 'not_installed',
        webPort: parsed.web_port,
        webBindLocal: parsed.web_bind_local,
        adminUser: saved?.admin_user || 'admin',
      });
      return { parsed, changed };
    });
    if (outcome.changed) live.notify(['servers']);
    res.json(outcome.parsed);
  }));

  router.get('/servers/:id/credentials', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const server = loadServer(id);
    const saved = readInstance(id);
    if (!saved) throw new HttpError(404, 'AdGuard Home не установлен на этой ноде');
    let password = null;
    if (saved.admin_password_enc) {
      try {
        password = decryptSecret(saved.admin_password_enc);
      } catch {
        password = null;
      }
    }
    res.json({
      web_url: webUrl(server.host, saved.web_port, Boolean(saved.web_bind_local)),
      web_port: saved.web_port,
      web_bind_local: Boolean(saved.web_bind_local),
      dns_address: server.host,
      dns_port: DNS_PORT,
      admin_user: saved.admin_user || 'admin',
      password,
    });
  }));

  router.post('/servers/:id', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const requestedPort = parseWebPort(req.body?.web_port, DEFAULT_WEB_PORT);
    if (!requestedPort) {
      throw new HttpError(400, 'Порт веб-интерфейса должен быть числом от 1024 до 65535 (кроме 3000)');
    }
    const requestedBindLocal = req.body?.web_bind_local;
    if (requestedBindLocal !== undefined && typeof requestedBindLocal !== 'boolean') {
      throw new HttpError(400, 'Поле web_bind_local должно быть логическим (true/false)');
    }
    const outcome = await runForServer(id, async (server) => {
      const existing = readInstance(id);
      const targetPort = existing?.web_port ?? requestedPort;
      const targetBindLocal = typeof requestedBindLocal === 'boolean' ? requestedBindLocal : Boolean(existing?.web_bind_local);
      const customClients = instanceCustomClients(existing);
      assertPortsFree(server, targetPort);

      let currentAccess = null;
      try {
        const beforeInstall = await runScript(server, 'status', { webPort: targetPort, webBindLocal: targetBindLocal });
        currentAccess = parseAccessConfig(beforeInstall.stdout);
      } catch {
      }
      const accessPayload = buildAccessPayload(customClients, currentAccess);

      let result;
      try {
        result = await runScript(server, 'install', { webPort: targetPort, webBindLocal: targetBindLocal, accessPayload });
      } catch (error) {
        try {
          const check = await runScript(server, 'status', { webPort: targetPort, webBindLocal: targetBindLocal });
          const parsed = parseStatus(check.stdout, server, existing);
          if (writeInstance(id, { installed: parsed.status !== 'not_installed', webPort: parsed.web_port, webBindLocal: parsed.web_bind_local })) {
            live.notify(['servers']);
          }
        } catch {
        }
        throw error;
      }

      const values = parseBlock(result.stdout, INSTALL_START, INSTALL_END);
      if (!values) throw new HttpError(502, 'Скрипт не подтвердил успешную установку AdGuard Home');

      const finalPort = parseWebPort(values.get('web_port'), targetPort) ?? targetPort;
      const adminUser = values.get('username') || 'admin';
      const rawPassword = values.get('password');
      const createdPassword = rawPassword && rawPassword !== '-' ? rawPassword : null;

      writeInstance(id, {
        installed: true,
        webPort: finalPort,
        webBindLocal: targetBindLocal,
        adminUser,
        password: createdPassword,
        customClients,
      });

      const saved = readInstance(id);
      let statusPayload;
      try {
        const statusResult = await runScript(server, 'status', { webPort: finalPort, webBindLocal: targetBindLocal });
        statusPayload = parseStatus(statusResult.stdout, server, saved);
      } catch {
        statusPayload = {
          status: 'running',
          container: 'running',
          web_port: finalPort,
          dns_port: DNS_PORT,
          web_url: webUrl(server.host, finalPort, targetBindLocal),
          web_bind_local: targetBindLocal,
          dns_address: server.host,
          admin_user: adminUser,
          has_password: Boolean(saved?.admin_password_enc),
          version: null,
          protection_enabled: true,
          allowed_clients: effectiveAllowedClients(customClients),
          custom_allowed_clients: customClients,
          effective_allowed_clients: effectiveAllowedClients(customClients),
          access_restricted: true,
          stats: null,
        };
      }

      events.log('info', 'adguard.installed', `AdGuard Home установлен на ноде «${server.name}» (веб-порт ${finalPort})`, {
        kind: 'server',
        id,
      });

      return {
        ...statusPayload,
        ...(createdPassword ? { created_password: createdPassword } : {}),
      };
    });
    live.notify(['servers']);
    res.json(outcome);
  }));

  router.post('/servers/:id/access', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const customClients = normalizeAllowedClientEntries(req.body?.custom_clients ?? []);
    if (customClients === null) {
      throw new HttpError(400, 'Дополнительные клиенты должны быть IP или CIDR, разделёнными запятыми/пробелами/строками (не более 100)');
    }
    const outcome = await runForServer(id, async (server) => {
      const saved = readInstance(id);
      if (!saved) throw new HttpError(404, 'AdGuard Home не установлен на этой ноде');

      const before = await runScript(server, 'status', { webPort: saved.web_port });
      const currentAccess = parseAccessConfig(before.stdout);
      if (!currentAccess) {
        throw new HttpError(502, 'Не удалось прочитать текущие access-настройки AdGuard Home; изменения не применены');
      }

      const accessPayload = buildAccessPayload(customClients, currentAccess);
      const result = await runScript(server, 'access', { webPort: saved.web_port, accessPayload });
      if (!result.stdout.includes('---DEMENTIA_ADGUARD_ACCESS_OK---')) {
        throw new HttpError(502, 'Скрипт не подтвердил обновление доступа AdGuard Home');
      }

      writeInstance(id, {
        installed: true,
        webPort: saved.web_port,
        adminUser: saved.admin_user,
        customClients,
      });
      const updated = readInstance(id);
      const statusResult = await runScript(server, 'status', { webPort: saved.web_port });
      const parsed = parseStatus(statusResult.stdout, server, updated);
      events.log('info', 'adguard.access_updated', `Обновлён список доступа AdGuard Home на ноде «${server.name}»`, {
        kind: 'server',
        id,
      });
      return parsed;
    });
    res.json(outcome);
  }));

  router.post('/servers/:id/protection', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    if (typeof req.body?.enabled !== 'boolean') {
      throw new HttpError(400, 'Укажите логическое поле enabled (true/false)');
    }
    const enabled = req.body.enabled;
    const outcome = await runForServer(id, async (server) => {
      const saved = readInstance(id);
      if (!saved) throw new HttpError(404, 'AdGuard Home не установлен на этой ноде');
      const result = await runScript(server, 'protection', {
        webPort: saved.web_port,
        protection: enabled ? 'true' : 'false',
      });
      if (!result.stdout.includes('---DEMENTIA_ADGUARD_PROTECTION_OK---')) {
        throw new HttpError(502, 'Скрипт не подтвердил переключение защиты AdGuard Home');
      }
      const statusResult = await runScript(server, 'status', { webPort: saved.web_port });
      const parsed = parseStatus(statusResult.stdout, server, saved);
      events.log(
        'info',
        enabled ? 'adguard.protection_on' : 'adguard.protection_off',
        `Защита AdGuard Home ${enabled ? 'включена' : 'приостановлена'} на ноде «${server.name}»`,
        { kind: 'server', id },
      );
      return parsed;
    });
    res.json(outcome);
  }));

  router.delete('/servers/:id', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    await runForServer(id, async (server) => {
      await removeAdguard(id, server);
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
          await removeAdguard(serverId, fresh);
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
      return row ? [DNS_PORT, row.web_port] : [];
    });
  }

  if (typeof ctx.registerUninstallBlocker === 'function') {
    ctx.registerUninstallBlocker(() => db.prepare(`
      SELECT s.id AS serverId, s.name AS name
      FROM plugin_adguard_instances i
      JOIN servers s ON s.id = i.server_id
      WHERE s.remote_panel_id IS NULL
      ORDER BY s.id ASC
    `).all().map((row) => ({ serverId: row.serverId, name: row.name })));
  }

  if (typeof ctx.registerNodeBadges === 'function') {
    ctx.registerNodeBadges((server) => {
      const serverId = Number(server?.id);
      return Number.isInteger(serverId) && serverId > 0 && readInstance(serverId) ? ['AdGuard Home'] : [];
    });
  }
}
