import { createHash, randomUUID } from 'node:crypto';
import { isIP } from 'node:net';
import { lookup } from 'node:dns/promises';

/**
 * Сирена (SIRENA) — SIEM & Intrusion Response Engine for Node Audit.
 * Серверный ESM-модуль официального runtime-плагина для Velafall Panel Runtime v2/v4.
 */

const AGENT_VERSION = '1.4.4';
const STATUS_START = '---DEMENTIA_SIRENA_STATUS---';
const STATUS_END = '---END_DEMENTIA_SIRENA_STATUS---';
const PULL_START = '---DEMENTIA_SIRENA_PULL---';
const PULL_END = '---END_DEMENTIA_SIRENA_PULL---';
const LOGS_START = '---DEMENTIA_SIRENA_LOGS---';
const LOGS_END = '---END_DEMENTIA_SIRENA_LOGS---';
const PORTS_START = '---DEMENTIA_SIRENA_PORTS---';
const PORTS_END = '---END_DEMENTIA_SIRENA_PORTS---';
const FAIL2BAN_START = '---DEMENTIA_SIRENA_FAIL2BAN---';
const FAIL2BAN_END = '---END_DEMENTIA_SIRENA_FAIL2BAN---';
const TRIAGE_START = '---DEMENTIA_SIRENA_TRIAGE---';
const TRIAGE_END = '---END_DEMENTIA_SIRENA_TRIAGE---';
const HYGIENE_START = '---DEMENTIA_SIRENA_HYGIENE---';
const HYGIENE_END = '---END_DEMENTIA_SIRENA_HYGIENE---';

const SETTINGS_KEY = 'plg_sirena_config';
const SEVERITY_ORDER = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
const VALID_SEVERITIES = new Set(['critical', 'high', 'medium', 'low', 'info']);
const VALID_ALERT_STATUSES = new Set(['open', 'ack', 'investigating', 'contained', 'resolved', 'false_positive']);
const VALID_CATEGORIES = new Set([
  'ssh', 'auth', 'exec', 'network', 'fim', 'docker', 'systemd', 'firewall',
  'anomaly', 'web', 'wordpress', 'database', 'mail',
  'vpn', 'dns', 'ftp', 'waf', 'malware', 'kernel',
]);
const MAX_ALERTS_PER_SERVER = 1000;
const MAX_OPEN_ALERTS_PER_RULE_NODE = 100;
const CLOSED_ALERT_STATUSES = ['resolved', 'false_positive', 'dismissed'];
const ANALYTICS_ALLOWED_DAYS = new Set([1, 7, 30]);
const ANALYTICS_GROUP_LIMIT = 20;
const ANALYTICS_CATEGORY_LIMIT = 20;
const ANALYTICS_ACTION_LIMIT = 50;
const MAX_AUDIT_ACTIONS = 10000;
const ANALYTICS_SEVERITY_BY_RANK = ['info', 'low', 'medium', 'high', 'critical'];

const DEFAULT_MODULES = {
  ssh: true,
  auditd: true,
  network: true,
  fim: true,
  docker: true,
  systemd: true,
  web: true,
  services: true,
  vpn: true,
  docker_logs: true,
};

const DEFAULT_SETTINGS = {
  poll_interval_sec: 30,
  retention_days: 14,
  max_events: 100000,
  telegram_min_severity: 'high',
  ssh_bruteforce_threshold: 6,
  port_scan_threshold: 15,
  allowlist_ips: [],
  ignore_panel_ssh: true,
};

const AGENT_SCRIPT = String.raw`#!/usr/bin/env python3
"""
Dementia Sirena Node Agent (stdlib only).
Collects SSH/Auth, Auditd/Proc Exec, Network/Firewall, FIM, Docker & Systemd events
into a bounded JSONL ring buffer with monotonic IDs for cursor-based SSH pull.
"""
import glob
import hashlib
import json
import os
import re
import signal
import socket
import shlex
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone

BASE_DIR = "/opt/dementia-sirena"
CONFIG_PATH = os.path.join(BASE_DIR, "config.json")
STATE_PATH = os.path.join(BASE_DIR, "state.json")
EVENTS_PATH = os.path.join(BASE_DIR, "events.jsonl")
EVENTS_ROTATED = os.path.join(BASE_DIR, "events.jsonl.1")
MAX_LOG_BYTES = 15 * 1024 * 1024

STOP_EVENT = threading.Event()

SUSPICIOUS_CMD_PATTERNS = [
    (re.compile(r"(?:curl|wget)\s+[^\n|]*\|\s*(?:ba)?sh\b", re.I), "Загрузка и исполнение скрипта через pipe", "T1059.004", "critical"),
    (re.compile(r"\bbash\s+-i\s+>&\s*/dev/tcp/", re.I), "Интерактивный reverse shell (bash /dev/tcp)", "T1059.004", "critical"),
    (re.compile(r"/dev/tcp/\d+\.\d+\.\d+\.\d+/\d+", re.I), "Сетевое перенаправление через /dev/tcp", "T1059.004", "critical"),
    (re.compile(r"\b(?:nc|ncat|netcat)\b[^\n]*\s(?:-e|-c)\s", re.I), "Подозрительный netcat shell (-e/-c)", "T1059", "critical"),
    (re.compile(r"\bpython[23]?\s+-c\s+.*socket\.socket", re.I), "Подозрительный Python socket one-liner", "T1059.006", "critical"),
    (re.compile(r"\bbase64\s+(?:-d|--decode)\b[^\n]*\|\s*(?:ba)?sh\b", re.I), "Декодирование base64 с выполнением в shell", "T1027", "critical"),
    (re.compile(r"\bchmod\s+(?:\+x|[0-7]*[1357][0-7]*)\s+(?:/tmp/|/dev/shm/|/var/tmp/)", re.I), "Выдача прав на исполнение в временном каталоге", "T1222.002", "high"),
    (re.compile(r"^(?:/tmp/|/dev/shm/|/var/tmp/)\S+", re.I), "Запуск исполняемого файла из временного каталога", "T1059", "critical"),
    (re.compile(r"\b(?:history\s+-c|shred\s+-|rm\s+-rf?\s+/var/log/|chattr\s+\+[ia])", re.I), "Попытка сокрытия следов или фиксации файлов", "T1070", "high"),
    (re.compile(r"\b(?:xmrig|minerd|cpuminer|kdevtmpfsi|kinsing)\b", re.I), "Признаки криптомайнера или известного вредоноса", "T1496", "critical"),
]

NOISY_BINARIES = {
    "/usr/bin/journalctl", "/bin/journalctl", "/usr/bin/ss", "/bin/ss",
    "/usr/sbin/ss", "/sbin/ss", "/usr/bin/awk", "/usr/bin/sed",
    "/usr/bin/grep", "/bin/grep", "/usr/bin/cat", "/bin/cat",
    "/usr/bin/date", "/bin/date", "/usr/bin/sleep", "/bin/sleep",
    "/usr/bin/ps", "/bin/ps", "/usr/bin/df", "/bin/df", "/usr/bin/free",
    "/usr/bin/uptime", "/usr/bin/stat", "/usr/bin/id", "/usr/bin/whoami",
    "/usr/bin/true", "/bin/true", "/usr/bin/false", "/bin/false",
}

AGENT_PATH = os.path.join(BASE_DIR, "agent.py")


def is_sirena_agent_process(exe, cmdline, pid=None, ppid=None):
    own_pid = os.getpid()
    if pid == own_pid or ppid == own_pid:
        return True

    agent_path = os.path.realpath(AGENT_PATH)
    exe_path = os.path.realpath(exe) if exe else ""
    if exe_path and exe_path == agent_path:
        return True

    try:
        argv = shlex.split(cmdline or "")
    except ValueError:
        argv = (cmdline or "").split()
    system_python = os.path.realpath("/usr/bin/python3")
    if len(argv) >= 2 and exe_path and exe_path == system_python:
        interpreter = os.path.basename(argv[0])
        script_path = os.path.realpath(argv[1])
        if re.fullmatch(r"python(?:\d+(?:\.\d+)?)?", interpreter) and script_path == agent_path:
            return True
    return False


def is_trusted_sshd_journal_entry(systemd_unit, comm):
    unit = str(systemd_unit or "").lower()
    if unit in ("ssh.service", "sshd.service"):
        return True
    if unit.startswith("sshd@") and unit.endswith(".service"):
        return True
    return str(comm or "") == "sshd"


def is_sshd_log_source(unit):
    u = str(unit or "").lower()
    if u in ("ssh", "sshd", "ssh.service", "sshd.service"):
        return True
    return u.startswith("sshd@") and u.endswith(".service")


def journal_auth_source(entry):
    systemd_unit = str(entry.get("_SYSTEMD_UNIT") or "")
    comm = str(entry.get("_COMM") or "")
    ident = str(entry.get("SYSLOG_IDENTIFIER") or "")
    if is_trusted_sshd_journal_entry(systemd_unit, comm):
        return "sshd"
    if ident and ident.lower() != "sshd":
        return ident
    return systemd_unit or comm


def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_config():
    default_mods = {
        "ssh": True, "auditd": True, "network": True, "fim": True,
        "docker": True, "systemd": True, "web": True, "services": True,
        "vpn": True, "docker_logs": True,
    }
    defaults = {
        "modules": dict(default_mods),
        "allowlist_ips": [],
        "ssh_bruteforce_threshold": 6,
        "port_scan_threshold": 15,
        "ignore_panel_ssh": True,
    }
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            defaults.update(data)
    except Exception:
        pass
    mods = defaults.get("modules")
    if not isinstance(mods, dict):
        defaults["modules"] = dict(default_mods)
    else:
        for k, v in default_mods.items():
            mods.setdefault(k, v)
    defaults["allowlist_set"] = {str(x).strip() for x in (defaults.get("allowlist_ips") or []) if str(x).strip()}
    return defaults


class EventWriter:
    def __init__(self):
        self._lock = threading.Lock()
        self._next_id = self._load_last_id() + 1

    def _load_last_id(self):
        last_id = 0
        try:
            with open(STATE_PATH, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            last_id = int(data.get("last_id", 0))
        except (FileNotFoundError, ValueError, TypeError, AttributeError):
            pass
        # The checkpoint can lag behind the journal after an unclean stop.
        for path in (EVENTS_PATH, EVENTS_ROTATED):
            try:
                with open(path, "a+b" if path == EVENTS_PATH else "rb") as fh:
                    pos = fh.seek(0, os.SEEK_END)
                    # Separate an interrupted write from the next JSON record.
                    if pos and path == EVENTS_PATH:
                        fh.seek(-1, os.SEEK_END)
                        if fh.read(1) != b"\n":
                            fh.write(b"\n")
                    tail = b""
                    while pos:
                        size = min(pos, 16384)
                        pos -= size
                        fh.seek(pos)
                        lines = (fh.read(size) + tail).split(b"\n")
                        tail = lines.pop(0) if pos else b""
                        for line in reversed(lines):
                            try:
                                return max(last_id, int(json.loads(line)["id"]))
                            except (ValueError, KeyError, TypeError):
                                continue
            except FileNotFoundError:
                continue
        return last_id

    def _save_last_id(self, last_id):
        tmp = STATE_PATH + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump({"last_id": last_id, "updated_at": utc_now()}, fh)
            os.replace(tmp, STATE_PATH)
        except Exception:
            pass

    def emit(self, event):
        with self._lock:
            eid = self._next_id
            self._next_id += 1
            rec = {
                "id": eid,
                "ts": event.get("ts") or utc_now(),
                "category": event.get("category", "anomaly"),
                "event_type": event.get("event_type", "generic"),
                "severity": event.get("severity", "info"),
                "title": str(event.get("title", "Событие"))[:240],
                "summary": str(event.get("summary", ""))[:600],
                "src_ip": event.get("src_ip") or None,
                "dst_ip": event.get("dst_ip") or None,
                "src_port": event.get("src_port"),
                "dst_port": event.get("dst_port"),
                "username": event.get("username") or None,
                "pid": event.get("pid"),
                "process_name": event.get("process_name") or None,
                "cmdline": str(event.get("cmdline") or "")[:1000] or None,
                "file_path": event.get("file_path") or None,
                "mitre_tactic": event.get("mitre_tactic") or None,
                "mitre_technique": event.get("mitre_technique") or None,
                "count": int(event.get("count") or 1),
                "details": event.get("details") if isinstance(event.get("details"), dict) else {},
                "raw_log": str(event.get("raw_log") or "")[:2000],
            }
            line = json.dumps(rec, ensure_ascii=False) + "\n"
            try:
                if os.path.exists(EVENTS_PATH) and os.path.getsize(EVENTS_PATH) >= MAX_LOG_BYTES:
                    try:
                        os.replace(EVENTS_PATH, EVENTS_ROTATED)
                    except Exception:
                        pass
                with open(EVENTS_PATH, "a", encoding="utf-8") as fh:
                    fh.write(line)
                if eid % 10 == 0 or rec["severity"] in ("high", "critical"):
                    self._save_last_id(eid)
            except Exception:
                pass

    def flush_state(self):
        with self._lock:
            self._save_last_id(self._next_id - 1)


def is_ignored_ip(ip, cfg):
    if not ip:
        return False
    ip = ip.strip()
    if ip in ("127.0.0.1", "::1", "0.0.0.0", "::", "*"):
        return True
    if ip.startswith("127.") or ip.startswith("::ffff:127."):
        return True
    if ip.startswith("::ffff:"):
        ip = ip[7:]
    return ip in cfg.get("allowlist_set", set())


def normalize_ip(raw):
    if not raw:
        return None
    s = raw.strip().strip("[]")
    if s.startswith("::ffff:"):
        s = s[7:]
    if "%" in s:
        s = s.split("%", 1)[0]
    return s or None


def decode_audit_hex(val):
    if not val:
        return ""
    if val.startswith('"') and val.endswith('"'):
        return val[1:-1]
    if len(val) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", val):
        try:
            raw = bytes.fromhex(val)
            return raw.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
        except Exception:
            return val
    return val


def check_suspicious_cmdline(cmdline):
    if not cmdline:
        return None
    for rx, desc, tech, sev in SUSPICIOUS_CMD_PATTERNS:
        if rx.search(cmdline):
            return (desc, tech, sev)
    return None


class SshAuthCollector(threading.Thread):
    def __init__(self, writer, cfg):
        super().__init__(daemon=True, name="ssh-auth")
        self.writer = writer
        self.cfg = cfg
        self._agg_lock = threading.Lock()
        self._agg = {}

    def _flush_loop(self):
        while not STOP_EVENT.is_set():
            STOP_EVENT.wait(15)
            self._flush_buckets(force=False)

    def _flush_buckets(self, force=False):
        now = time.time()
        to_emit = []
        with self._agg_lock:
            for key in list(self._agg.keys()):
                item = self._agg[key]
                if force or (now - item["first_t"] >= 14):
                    to_emit.append(self._agg.pop(key))
        for item in to_emit:
            users = sorted(item["users"])[:12]
            cnt = item["count"]
            sev = "high" if cnt >= int(self.cfg.get("ssh_bruteforce_threshold", 6)) else ("medium" if cnt >= 3 else "low")
            title = f"Неудачный вход SSH ({cnt}x)" if cnt > 1 else "Неудачный вход SSH"
            summary = f"IP {item['ip']} -> логины: {', '.join(users) if users else 'неизвестно'}"
            self.writer.emit({
                "category": "ssh",
                "event_type": "ssh_failed",
                "severity": sev,
                "title": title,
                "summary": summary,
                "src_ip": item["ip"],
                "username": users[0] if users else None,
                "process_name": "sshd",
                "mitre_tactic": "Credential Access",
                "mitre_technique": "T1110",
                "count": cnt,
                "details": {"usernames": users, "reason": item["reason"], "first_ts": item["first_ts"], "last_ts": item["last_ts"]},
                "raw_log": item["sample_raw"],
            })

    def _record_fail(self, ip, user, reason, raw):
        ip = normalize_ip(ip)
        if not ip or is_ignored_ip(ip, self.cfg):
            return
        key = (ip, reason)
        now = time.time()
        ts = utc_now()
        with self._agg_lock:
            bucket = self._agg.get(key)
            if not bucket:
                self._agg[key] = {
                    "ip": ip,
                    "reason": reason,
                    "users": {user} if user else set(),
                    "count": 1,
                    "first_t": now,
                    "first_ts": ts,
                    "last_ts": ts,
                    "sample_raw": raw,
                }
            else:
                bucket["count"] += 1
                if user:
                    bucket["users"].add(user)
                bucket["last_ts"] = ts

    def _parse_line(self, unit, msg):
        if not msg:
            return

        ssh_source = is_sshd_log_source(unit)
        m = re.search(r"Failed\s+(password|publickey)\s+for\s+(?:invalid user\s+)?(\S+)\s+from\s+(\S+)\s+port\s+(\d+)", msg) if ssh_source else None
        if m:
            self._record_fail(m.group(3), m.group(2), f"failed_{m.group(1)}", msg)
            return

        m = re.search(r"Invalid user\s+(\S+)\s+from\s+(\S+)", msg) if ssh_source else None
        if m:
            self._record_fail(m.group(2), m.group(1), "invalid_user", msg)
            return

        m = re.search(r"Connection closed by (?:authenticating|invalid) user\s+(\S+)\s+(\S+)\s+port\s+(\d+)", msg) if ssh_source else None
        if m:
            self._record_fail(m.group(2), m.group(1), "preauth_closed", msg)
            return

        m = re.search(r"Accepted\s+(publickey|password|keyboard-interactive\S*)\s+for\s+(\S+)\s+from\s+(\S+)\s+port\s+(\d+)(.*)", msg) if ssh_source else None
        if m:
            method, user, ip, port, rest = m.group(1), m.group(2), normalize_ip(m.group(3)), int(m.group(4)), m.group(5)
            if is_ignored_ip(ip, self.cfg):
                return
            fp_m = re.search(r"(SHA256:\S+|MD5:\S+)", rest or "")
            fp = fp_m.group(1) if fp_m else None
            sev = "medium" if method == "password" else "info"
            self.writer.emit({
                "category": "ssh",
                "event_type": "ssh_login",
                "severity": sev,
                "title": f"Успешный вход SSH ({user})",
                "summary": f"Метод: {method}, IP: {ip}:{port}" + (f", ключ: {fp}" if fp else ""),
                "src_ip": ip,
                "src_port": port,
                "username": user,
                "process_name": "sshd",
                "mitre_tactic": "Initial Access",
                "mitre_technique": "T1078",
                "details": {"method": method, "fingerprint": fp},
                "raw_log": msg,
            })
            return

        if "sudo" in (unit or "").lower() or "COMMAND=" in msg:
            m = re.search(r"^\s*(\S+)\s*:.*PWD=([^;]+);\s*USER=([^;]+);\s*COMMAND=(.+)$", msg)
            if m:
                actor, pwd, target, cmd = m.group(1), m.group(2).strip(), m.group(3).strip(), m.group(4).strip()
                susp = check_suspicious_cmdline(cmd)
                sev = susp[2] if susp else ("medium" if target == "root" else "low")
                self.writer.emit({
                    "category": "auth",
                    "event_type": "sudo_exec",
                    "severity": sev,
                    "title": f"Команда sudo от {actor} → {target}",
                    "summary": cmd[:200],
                    "username": actor,
                    "process_name": "sudo",
                    "cmdline": cmd,
                    "mitre_tactic": "Privilege Escalation",
                    "mitre_technique": susp[1] if susp else "T1548.003",
                    "details": {"target_user": target, "pwd": pwd},
                    "raw_log": msg,
                })
                return
            if "authentication failure" in msg.lower() or "NOT in sudoers" in msg:
                u_m = re.search(r"^\s*(\S+)\s*:", msg)
                self.writer.emit({
                    "category": "auth",
                    "event_type": "sudo_failed",
                    "severity": "high",
                    "title": "Отказ или ошибка sudo",
                    "summary": msg[:240],
                    "username": u_m.group(1) if u_m else None,
                    "process_name": "sudo",
                    "mitre_tactic": "Privilege Escalation",
                    "mitre_technique": "T1548.003",
                    "raw_log": msg,
                })
                return

        if any(tok in msg.lower() for tok in ("new user:", "new group:", "password changed for", "delete user", "add '")):
            self.writer.emit({
                "category": "auth",
                "event_type": "user_change",
                "severity": "high",
                "title": "Изменение учётных записей или паролей",
                "summary": msg[:260],
                "process_name": unit or "usermod",
                "mitre_tactic": "Persistence",
                "mitre_technique": "T1136",
                "raw_log": msg,
            })
            return

        # PAM authentication failures (non-sshd services: login, su, chpasswd, etc.)
        u_l = (unit or "").lower()
        m_l = msg.lower()
        if ("pam_unix" in m_l or "pam_faillock" in m_l) and ("authentication failure" in m_l or "account locked" in m_l) and "sshd" not in u_l:
            rhost_m = re.search(r"\brhost=([^\s;]+)", msg)
            user_m = re.search(r"\buser=([^\s;]+)", msg)
            ip = normalize_ip(rhost_m.group(1)) if rhost_m else None
            usr = user_m.group(1) if user_m else None
            if not (ip and is_ignored_ip(ip, self.cfg)):
                self.writer.emit({
                    "category": "auth",
                    "event_type": "pam_auth_failed",
                    "severity": "high" if "account locked" in m_l else "medium",
                    "title": f"Ошибка PAM-аутентификации ({unit or 'pam'})",
                    "summary": f"Пользователь: {usr or '—'}, источник: {ip or 'local'} — {msg[:180]}",
                    "src_ip": ip,
                    "username": usr,
                    "process_name": unit or "pam",
                    "mitre_tactic": "Credential Access",
                    "mitre_technique": "T1110",
                    "raw_log": msg[:1500],
                })
            return

        # Cron: подозрительные команды и изменение crontab
        if u_l in ("cron", "crond", "crontab") or "crontab" in u_l:
            cmd_m = re.search(r"\(([^)]+)\)\s+CMD\s+\((.+)\)\s*$", msg)
            if cmd_m:
                actor, cmd = cmd_m.group(1).strip(), cmd_m.group(2).strip()
                susp = check_suspicious_cmdline(cmd)
                if susp:
                    self.writer.emit({
                        "category": "exec",
                        "event_type": "cron_suspicious",
                        "severity": susp[2],
                        "title": f"Подозрительная команда в cron ({actor}): {susp[0]}",
                        "summary": cmd[:220],
                        "username": actor,
                        "process_name": "cron",
                        "cmdline": cmd,
                        "mitre_tactic": "Execution",
                        "mitre_technique": "T1053.003",
                        "raw_log": msg[:1500],
                    })
                return
            tamper_m = re.search(r"\(([^)]+)\)\s+(REPLACE|EDIT|DELETE)\s+\(([^)]+)\)", msg)
            if tamper_m:
                actor, action, target = tamper_m.group(1), tamper_m.group(2), tamper_m.group(3)
                self.writer.emit({
                    "category": "auth",
                    "event_type": "cron_tamper",
                    "severity": "medium",
                    "title": f"Изменение crontab ({action}) пользователем {actor}",
                    "summary": f"Цель: {target} — {msg[:200]}",
                    "username": actor,
                    "process_name": "crontab",
                    "mitre_tactic": "Persistence",
                    "mitre_technique": "T1053.003",
                    "raw_log": msg[:1500],
                })

    def run(self):
        threading.Thread(target=self._flush_loop, daemon=True, name="ssh-flush").start()
        while not STOP_EVENT.is_set():
            proc = None
            try:
                cmd = [
                    "journalctl", "-n", "0", "-f", "-o", "json",
                    "_SYSTEMD_UNIT=ssh.service", "+",
                    "_SYSTEMD_UNIT=sshd.service", "+",
                    "_SYSTEMD_UNIT=sshd@.service", "+",
                    "_COMM=sshd", "+",
                    "SYSLOG_IDENTIFIER=sshd", "SYSLOG_IDENTIFIER=sudo", "SYSLOG_IDENTIFIER=su", "SYSLOG_IDENTIFIER=login",
                    "SYSLOG_IDENTIFIER=CRON", "SYSLOG_IDENTIFIER=crond", "SYSLOG_IDENTIFIER=crontab",
                    "SYSLOG_IDENTIFIER=useradd", "SYSLOG_IDENTIFIER=usermod", "SYSLOG_IDENTIFIER=userdel",
                    "SYSLOG_IDENTIFIER=passwd", "SYSLOG_IDENTIFIER=chpasswd",
                ]
                proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)
                for line in proc.stdout:
                    if STOP_EVENT.is_set():
                        break
                    try:
                        entry = json.loads(line)
                        unit = journal_auth_source(entry)
                        msg = entry.get("MESSAGE") or ""
                        if isinstance(msg, list):
                            msg = bytes(msg).decode("utf-8", errors="replace")
                        self._parse_line(str(unit), str(msg))
                    except Exception:
                        continue
            except FileNotFoundError:
                self._tail_auth_file()
            except Exception:
                time.sleep(3)
            finally:
                if proc and proc.poll() is None:
                    proc.terminate()
            STOP_EVENT.wait(2)
        self._flush_buckets(force=True)

    @staticmethod
    def _split_auth_line(line):
        iso = re.match(r"^\S+\s+\S+\s+([^\s:\[]+)(?:\[\d+\])?:\s+(.*)$", line)
        if iso:
            return iso.group(1), iso.group(2)
        traditional = re.match(r"^\S+\s+\S+\s+\S+\s+\S+\s+([^\s:\[]+)(?:\[\d+\])?:\s+(.*)$", line)
        if traditional:
            return traditional.group(1), traditional.group(2)
        return "auth", line

    def _tail_auth_file(self):
        path = "/var/log/auth.log" if os.path.exists("/var/log/auth.log") else "/var/log/secure"
        if not os.path.exists(path):
            STOP_EVENT.wait(10)
            return
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            fh.seek(0, os.SEEK_END)
            inode = os.fstat(fh.fileno()).st_ino
            while not STOP_EVENT.is_set():
                line = fh.readline()
                if not line:
                    try:
                        if not os.path.exists(path) or os.stat(path).st_ino != inode:
                            return
                    except Exception:
                        return
                    STOP_EVENT.wait(1)
                    continue
                ident, parsed_msg = self._split_auth_line(line.strip())
                self._parse_line(ident, parsed_msg)


class AuditExecCollector(threading.Thread):
    def __init__(self, writer, cfg):
        super().__init__(daemon=True, name="audit-exec")
        self.writer = writer
        self.cfg = cfg

    def _emit_exec(self, exe, cmdline, pid, uid, ppid, cwd, raw):
        if not cmdline and not exe:
            return
        if exe in NOISY_BINARIES and not check_suspicious_cmdline(cmdline):
            return
        if self.cfg.get("ignore_panel_ssh", True) and is_sirena_agent_process(exe, cmdline, pid, ppid):
            return
        susp = check_suspicious_cmdline(cmdline or exe or "")
        deleted_bin = "(deleted)" in (exe or "")
        if deleted_bin and not susp:
            susp = ("Запуск удалённого с диска бинарника (deleted)", "T1055", "critical")
        if susp:
            self.writer.emit({
                "category": "exec",
                "event_type": "suspicious_exec",
                "severity": susp[2],
                "title": susp[0],
                "summary": (cmdline or exe)[:260],
                "username": f"uid:{uid}" if uid is not None else None,
                "pid": pid,
                "process_name": os.path.basename(exe) if exe else None,
                "cmdline": cmdline or exe,
                "file_path": exe or None,
                "mitre_tactic": "Execution",
                "mitre_technique": susp[1],
                "details": {"uid": uid, "ppid": ppid, "cwd": cwd},
                "raw_log": raw[:1500],
            })
        else:
            interesting = (
                (exe and any(exe.endswith(x) for x in ("/bash", "/sh", "/dash", "/zsh", "/python3", "/perl", "/curl", "/wget", "/nc", "/ncat", "/ssh", "/scp", "/rsync", "/systemctl", "/iptables", "/nft", "/docker", "/crontab", "/useradd", "/usermod", "/passwd", "/visudo", "/insmod", "/modprobe")))
            )
            if interesting:
                self.writer.emit({
                    "category": "exec",
                    "event_type": "execve",
                    "severity": "info",
                    "title": f"Запуск процесса: {os.path.basename(exe or 'cmd')}",
                    "summary": (cmdline or exe)[:240],
                    "username": f"uid:{uid}" if uid is not None else None,
                    "pid": pid,
                    "process_name": os.path.basename(exe) if exe else None,
                    "cmdline": cmdline or exe,
                    "file_path": exe or None,
                    "mitre_tactic": "Execution",
                    "mitre_technique": "T1059",
                    "details": {"uid": uid, "ppid": ppid, "cwd": cwd},
                    "raw_log": raw[:1500],
                })

    def _run_audit_tail(self):
        path = "/var/log/audit/audit.log"
        pending = {}
        last_flush = time.time()

        def flush_pending(now_ts):
            for eid in list(pending.keys()):
                item = pending[eid]
                if now_ts - item["t"] >= 1.5:
                    pending.pop(eid, None)
                    self._emit_exec(item.get("exe"), item.get("cmdline"), item.get("pid"), item.get("uid"), item.get("ppid"), item.get("cwd"), item.get("raw", ""))

        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            fh.seek(0, os.SEEK_END)
            inode = os.fstat(fh.fileno()).st_ino
            while not STOP_EVENT.is_set():
                line = fh.readline()
                now = time.time()
                if (now - last_flush >= 2 or len(pending) > 500) and pending:
                    flush_pending(now)
                    if len(pending) > 1000:
                        for eid in list(pending.keys())[:len(pending) - 500]:
                            pending.pop(eid, None)
                    last_flush = now
                if not line:
                    try:
                        if os.stat(path).st_ino != inode:
                            return
                    except Exception:
                        pass
                    STOP_EVENT.wait(0.5)
                    continue

                m_id = re.search(r"type=(\S+)\s+msg=audit\(([^)]+)\):\s*(.*)", line)
                if not m_id:
                    continue
                rtype, aid, body = m_id.group(1), m_id.group(2), m_id.group(3)
                if rtype == "SYSCALL" and ("sirena_exec" in body or "sirena_mod" in body):
                    exe_m = re.search(r'exe="([^"]+)"', body)
                    pid_m = re.search(r"\bpid=(\d+)", body)
                    ppid_m = re.search(r"\bppid=(\d+)", body)
                    uid_m = re.search(r"\buid=(\d+)", body)
                    pending[aid] = {
                        "t": time.time(),
                        "exe": exe_m.group(1) if exe_m else "",
                        "pid": int(pid_m.group(1)) if pid_m else None,
                        "ppid": int(ppid_m.group(1)) if ppid_m else None,
                        "uid": int(uid_m.group(1)) if uid_m else None,
                        "cmdline": "",
                        "cwd": "",
                        "raw": line.strip(),
                    }
                elif rtype == "EXECVE" and aid in pending:
                    args = re.findall(r'a\d+=("[^"]*"|\S+)', body)
                    pending[aid]["cmdline"] = " ".join(decode_audit_hex(a) for a in args)
                elif rtype == "PROCTITLE" and aid in pending and not pending[aid]["cmdline"]:
                    pt_m = re.search(r"proctitle=(\S+)", body)
                    if pt_m:
                        pending[aid]["cmdline"] = decode_audit_hex(pt_m.group(1))
                elif rtype == "CWD" and aid in pending:
                    cwd_m = re.search(r'cwd="([^"]+)"', body)
                    if cwd_m:
                        pending[aid]["cwd"] = cwd_m.group(1)

    def _run_proc_fallback(self):
        seen = set()
        try:
            for name in os.listdir("/proc"):
                if name.isdigit():
                    seen.add(int(name))
        except Exception:
            pass
        while not STOP_EVENT.is_set():
            STOP_EVENT.wait(3)
            current = set()
            try:
                for name in os.listdir("/proc"):
                    if not name.isdigit():
                        continue
                    pid = int(name)
                    current.add(pid)
                    if pid in seen:
                        continue
                    try:
                        with open(f"/proc/{pid}/cmdline", "rb") as fh:
                            cmdline = fh.read().replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
                        exe = ""
                        try:
                            exe = os.readlink(f"/proc/{pid}/exe")
                        except Exception:
                            pass
                        uid = None
                        ppid = None
                        try:
                            with open(f"/proc/{pid}/status", "r", encoding="utf-8", errors="replace") as fh:
                                for ln in fh:
                                    if ln.startswith("Uid:"):
                                        uid = int(ln.split()[1])
                                    elif ln.startswith("PPid:"):
                                        ppid = int(ln.split()[1])
                        except Exception:
                            pass
                        self._emit_exec(exe, cmdline, pid, uid, ppid, "", f"proc pid={pid} exe={exe} cmd={cmdline}")
                    except Exception:
                        continue
            except Exception:
                pass
            seen = current

    def run(self):
        while not STOP_EVENT.is_set():
            if os.path.exists("/var/log/audit/audit.log") and os.access("/var/log/audit/audit.log", os.R_OK):
                try:
                    self._run_audit_tail()
                    continue
                except Exception:
                    pass
            self._run_proc_fallback()


class NetworkCollector(threading.Thread):
    def __init__(self, writer, cfg):
        super().__init__(daemon=True, name="network")
        self.writer = writer
        self.cfg = cfg

    @staticmethod
    def _parse_addr_port(token):
        token = token.strip()
        if not token or token == "*:*":
            return None, None
        if token.startswith("["):
            m = re.match(r"^\[([^\]]+)\]:(\d+|\*)$", token)
            if m:
                return normalize_ip(m.group(1)), (int(m.group(2)) if m.group(2).isdigit() else None)
        idx = token.rfind(":")
        if idx > 0:
            ip = normalize_ip(token[:idx])
            p = token[idx + 1:]
            return ip, (int(p) if p.isdigit() else None)
        return None, None

    @staticmethod
    def _parse_proc(rest):
        m = re.search(r'\("([^"]+)",pid=(\d+)', rest or "")
        if m:
            return m.group(1), int(m.group(2))
        return None, None

    def _read_listeners(self):
        out = {}
        try:
            res = subprocess.run(["ss", "-tulnpH"], capture_output=True, text=True, timeout=5)
            for line in res.stdout.splitlines():
                parts = line.split()
                if len(parts) < 5:
                    continue
                proto = parts[0]
                local_ip, local_port = self._parse_addr_port(parts[4])
                if not local_port:
                    continue
                proc, pid = self._parse_proc(" ".join(parts[6:]))
                out[(proto, local_ip or "*", local_port)] = (proc, pid, line.strip())
        except Exception:
            pass
        return out

    def _read_established(self):
        conns = {}
        try:
            res = subprocess.run(["ss", "-tunapH"], capture_output=True, text=True, timeout=5)
            for line in res.stdout.splitlines():
                parts = line.split()
                if len(parts) < 6 or parts[1] != "ESTAB":
                    continue
                proto = parts[0]
                lip, lport = self._parse_addr_port(parts[4])
                rip, rport = self._parse_addr_port(parts[5])
                if not rip or is_ignored_ip(rip, self.cfg):
                    continue
                proc, pid = self._parse_proc(" ".join(parts[6:]))
                conns[(proto, rip, rport, lport, proc)] = (lip, pid, line.strip())
        except Exception:
            pass
        return conns

    def _tail_fail2ban(self):
        path = "/var/log/fail2ban.log"
        while not STOP_EVENT.is_set():
            if not os.path.exists(path):
                STOP_EVENT.wait(30)
                continue
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    fh.seek(0, os.SEEK_END)
                    inode = os.fstat(fh.fileno()).st_ino
                    while not STOP_EVENT.is_set():
                        line = fh.readline()
                        if not line:
                            try:
                                if not os.path.exists(path) or os.stat(path).st_ino != inode:
                                    break
                            except Exception:
                                break
                            STOP_EVENT.wait(2)
                            continue
                        m = re.search(r"\[([^\]]+)\]\s+(Ban|Unban)\s+(\S+)", line)
                        if m:
                            jail, action, ip = m.group(1), m.group(2), normalize_ip(m.group(3))
                            self.writer.emit({
                                "category": "firewall",
                                "event_type": "fail2ban_ban" if action == "Ban" else "fail2ban_unban",
                                "severity": "medium" if action == "Ban" else "info",
                                "title": f"Fail2ban {action}: {ip} ({jail})",
                                "summary": f"Jail: {jail}, IP: {ip}",
                                "src_ip": ip,
                                "process_name": "fail2ban",
                                "mitre_tactic": "Initial Access",
                                "mitre_technique": "T1110",
                                "details": {"jail": jail, "action": action},
                                "raw_log": line.strip(),
                            })
            except Exception:
                STOP_EVENT.wait(10)

    def _parse_kernel_line(self, line, buckets, wg_buckets=None, segfault_seen=None):
        s = (line or "").strip()
        if not s:
            return
        s_l = s.lower()
        now = time.time()

        # Kernel OOM killer
        if "out of memory: killed process" in s_l or "oom-kill:constraint=" in s_l or "killed process" in s_l and "oom" in s_l:
            oom_m = re.search(r"killed process\s+(\d+)\s+\(([^)]+)\)", s, re.I)
            pid = int(oom_m.group(1)) if oom_m else None
            proc_name = oom_m.group(2) if oom_m else "kernel"
            self.writer.emit({
                "category": "kernel",
                "event_type": "kernel_oom_kill",
                "severity": "high",
                "title": f"OOM Killer завершил процесс {proc_name}" + (f" (PID {pid})" if pid else ""),
                "summary": s[:240],
                "pid": pid,
                "process_name": proc_name,
                "mitre_tactic": "Impact",
                "mitre_technique": "T1499",
                "raw_log": s[:1500],
            })
            return

        # Out-of-tree / unsigned kernel module load
        if "loading out-of-tree module taints kernel" in s_l or "module verification failed" in s_l:
            self.writer.emit({
                "category": "kernel",
                "event_type": "kernel_module_load",
                "severity": "high",
                "title": "Загружен неподписанный или сторонний модуль ядра",
                "summary": s[:240],
                "process_name": "kernel",
                "mitre_tactic": "Persistence",
                "mitre_technique": "T1547.006",
                "raw_log": s[:1500],
            })
            return

        # Kernel segfault / GPF / NULL dereference (rate-limited per process)
        if "segfault at" in s_l or "general protection fault" in s_l or "bug: kernel null pointer" in s_l:
            sf_m = re.search(r"([a-zA-Z0-9._-]+)\[(\d+)\]:\s*segfault", s)
            proc_name = sf_m.group(1) if sf_m else "kernel"
            pid = int(sf_m.group(2)) if sf_m else None
            seen = segfault_seen if segfault_seen is not None else {}
            if now - seen.get(proc_name, 0) >= 60:
                seen[proc_name] = now
                self.writer.emit({
                    "category": "kernel",
                    "event_type": "kernel_segfault",
                    "severity": "medium",
                    "title": f"Аварийное завершение процесса ({proc_name})",
                    "summary": s[:240],
                    "pid": pid,
                    "process_name": proc_name,
                    "raw_log": s[:1500],
                })
            return

        # Kernel WireGuard / AmneziaWG invalid handshake / MAC / unallowed IP
        if ("wireguard:" in s_l or "amneziawg:" in s_l) and any(
            tok in s_l for tok in ("invalid handshake", "invalid mac", "handshake did not complete", "unallowed src ip")
        ):
            ip_m = re.search(r"(?:from\s+|peer\s+\d+\s+\()?(\[?[0-9a-fA-F.:]+\]?):\d+", s)
            src = normalize_ip(ip_m.group(1).strip("[]")) if ip_m else None
            if src and not is_ignored_ip(src, self.cfg):
                wb = wg_buckets if wg_buckets is not None else {}
                b = wb.get(src)
                if not b or now - b["t"] > 60:
                    b = {"t": now, "count": 0, "emitted": False, "raw": s}
                    wb[src] = b
                b["count"] += 1
                if not b["emitted"] and b["count"] >= 5:
                    b["emitted"] = True
                    self.writer.emit({
                        "category": "vpn",
                        "event_type": "vpn_handshake_invalid",
                        "severity": "medium",
                        "title": f"Некорректные handshake WireGuard/AWG с {src} ({b['count']}x)",
                        "summary": s[:240],
                        "src_ip": src,
                        "process_name": "wireguard",
                        "mitre_tactic": "Reconnaissance",
                        "mitre_technique": "T1595",
                        "count": b["count"],
                        "raw_log": b["raw"][:1500],
                    })
            return

        # UFW / nftables / iptables drops & rejects
        if not any(tag in s for tag in ("UFW BLOCK", "UFW AUDIT", "IPTABLES", "NFT_DROP", "NFT_REJECT", "DEMENTIA_DROP", "SIRENA_BLOCK", "DROP IN=", "REJECT IN=", "IN=")):
            return
        src_m = re.search(r"\bSRC=(\S+)", s)
        dpt_m = re.search(r"\bDPT=(\d+)", s)
        if not src_m:
            return
        src = normalize_ip(src_m.group(1))
        if not src or is_ignored_ip(src, self.cfg):
            return
        dpt = int(dpt_m.group(1)) if dpt_m else 0
        b = buckets.get(src)
        if not b or now - b["t"] > 60:
            b = {"t": now, "ports": set(), "count": 0, "emitted_scan": False, "emitted_burst": False, "raw": s}
            buckets[src] = b
        b["count"] += 1
        if dpt:
            b["ports"].add(dpt)
        thresh = int(self.cfg.get("port_scan_threshold", 15))
        if not b["emitted_scan"] and len(b["ports"]) >= thresh:
            b["emitted_scan"] = True
            self.writer.emit({
                "category": "firewall",
                "event_type": "port_scan",
                "severity": "medium",
                "title": f"Сканирование портов с {src}",
                "summary": f"Отклонено пакетов: {b['count']}, уникальных портов: {len(b['ports'])}",
                "src_ip": src,
                "mitre_tactic": "Discovery",
                "mitre_technique": "T1046",
                "count": b["count"],
                "details": {"ports": sorted(b["ports"])[:30]},
                "raw_log": b["raw"][:1500],
            })
        elif not b["emitted_scan"] and not b["emitted_burst"] and b["count"] >= max(30, thresh * 2):
            b["emitted_burst"] = True
            self.writer.emit({
                "category": "firewall",
                "event_type": "firewall_drop_burst",
                "severity": "high" if b["count"] >= max(60, thresh * 4) else "medium",
                "title": f"Всплеск блокировок Firewall с {src} ({b['count']}x)",
                "summary": f"Отклонено пакетов: {b['count']}, порты: {', '.join(str(p) for p in sorted(b['ports'])[:10]) or '—'}",
                "src_ip": src,
                "mitre_tactic": "Impact",
                "mitre_technique": "T1498",
                "count": b["count"],
                "details": {"ports": sorted(b["ports"])[:30]},
                "raw_log": b["raw"][:1500],
            })

    def _tail_kernel_drops(self):
        buckets = {}
        wg_buckets = {}
        segfault_seen = {}
        last_prune = time.time()
        while not STOP_EVENT.is_set():
            proc = None
            try:
                proc = subprocess.Popen(["journalctl", "-k", "-n", "0", "-f", "-o", "cat"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)
                for line in proc.stdout:
                    if STOP_EVENT.is_set():
                        break
                    self._parse_kernel_line(line, buckets, wg_buckets, segfault_seen)
                    now = time.time()
                    if now - last_prune >= 60 or len(buckets) > 2000:
                        last_prune = now
                        for k in [k for k, v in buckets.items() if now - v["t"] > 120]:
                            buckets.pop(k, None)
                        for k in [k for k, v in wg_buckets.items() if now - v["t"] > 120]:
                            wg_buckets.pop(k, None)
                        for k in [k for k, t in segfault_seen.items() if now - t > 300]:
                            segfault_seen.pop(k, None)
            except Exception:
                STOP_EVENT.wait(10)
            finally:
                if proc and proc.poll() is None:
                    proc.terminate()

    def run(self):
        threading.Thread(target=self._tail_fail2ban, daemon=True, name="fail2ban").start()
        threading.Thread(target=self._tail_kernel_drops, daemon=True, name="kdrops").start()
        listen_base = self._read_listeners()
        estab_seen = set(self._read_established().keys())
        while not STOP_EVENT.is_set():
            STOP_EVENT.wait(5)
            cur_listen = self._read_listeners()
            for key, (proc, pid, raw) in cur_listen.items():
                if key not in listen_base:
                    proto, lip, lport = key
                    external = lip not in ("127.0.0.1", "::1") and not (lip or "").startswith("127.")
                    self.writer.emit({
                        "category": "network",
                        "event_type": "listen_added",
                        "severity": "high" if external else "low",
                        "title": f"Открыт новый порт {proto.upper()}/{lport}",
                        "summary": f"Адрес: {lip}:{lport}, процесс: {proc or 'неизвестно'} (PID {pid or '?'})",
                        "dst_ip": lip,
                        "dst_port": lport,
                        "pid": pid,
                        "process_name": proc,
                        "mitre_tactic": "Command and Control",
                        "mitre_technique": "T1571",
                        "details": {"protocol": proto, "external": external},
                        "raw_log": raw,
                    })
            for key, (proc, pid, raw) in listen_base.items():
                if key not in cur_listen:
                    proto, lip, lport = key
                    self.writer.emit({
                        "category": "network",
                        "event_type": "listen_removed",
                        "severity": "info",
                        "title": f"Закрыт порт {proto.upper()}/{lport}",
                        "summary": f"Адрес: {lip}:{lport}, процесс: {proc or 'неизвестно'}",
                        "dst_ip": lip,
                        "dst_port": lport,
                        "pid": pid,
                        "process_name": proc,
                        "raw_log": raw,
                    })
            listen_base = cur_listen

            cur_estab = self._read_established()
            for key, (lip, pid, raw) in cur_estab.items():
                if key not in estab_seen:
                    proto, rip, rport, lport, proc = key
                    direction = "in" if (lport is not None and lport < 32768 and (rport or 0) >= 1024) else "out"
                    self.writer.emit({
                        "category": "network",
                        "event_type": "net_connect",
                        "severity": "info",
                        "title": f"Внешнее подключение ({'входящее' if direction == 'in' else 'исходящее'}): {rip}",
                        "summary": f"{proto.upper()} {lip or '*'}:{lport} ↔ {rip}:{rport} ({proc or 'unknown'})",
                        "src_ip": rip if direction == "in" else lip,
                        "dst_ip": lip if direction == "in" else rip,
                        "src_port": rport if direction == "in" else lport,
                        "dst_port": lport if direction == "in" else rport,
                        "pid": pid,
                        "process_name": proc,
                        "details": {"direction": direction, "protocol": proto, "remote_ip": rip, "remote_port": rport},
                        "raw_log": raw,
                    })
            estab_seen = set(cur_estab.keys())


class FimCollector(threading.Thread):
    WATCH_PATTERNS = [
        "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers",
        "/etc/ssh/sshd_config", "/etc/crontab", "/root/.ssh/authorized_keys",
        "/home/*/.ssh/authorized_keys", "/etc/cron.d/*", "/etc/systemd/system/*.service",
    ]
    CRITICAL_FILES = {"/etc/shadow", "/etc/sudoers", "/etc/passwd", "/etc/ssh/sshd_config"}

    def __init__(self, writer, cfg):
        super().__init__(daemon=True, name="fim")
        self.writer = writer
        self.cfg = cfg

    def _snapshot(self):
        snap = {}
        for pattern in self.WATCH_PATTERNS:
            for path in glob.glob(pattern):
                if not os.path.isfile(path) or os.path.islink(path):
                    continue
                if "dementia-sirena" in path:
                    continue
                try:
                    h = hashlib.sha256()
                    with open(path, "rb") as fh:
                        while True:
                            chunk = fh.read(65536)
                            if not chunk:
                                break
                            h.update(chunk)
                    st = os.stat(path)
                    snap[path] = (h.hexdigest(), int(st.st_mtime), st.st_size)
                except Exception:
                    continue
        return snap

    def run(self):
        baseline = self._snapshot()
        while not STOP_EVENT.is_set():
            STOP_EVENT.wait(15)
            current = self._snapshot()
            for path, meta in current.items():
                if path not in baseline:
                    sev = "critical" if ("authorized_keys" in path or path in self.CRITICAL_FILES) else "high"
                    self.writer.emit({
                        "category": "fim",
                        "event_type": "fim_created",
                        "severity": sev,
                        "title": f"Создан критичный файл: {path}",
                        "summary": f"SHA-256: {meta[0][:16]}…, размер: {meta[2]} Б",
                        "file_path": path,
                        "mitre_tactic": "Persistence",
                        "mitre_technique": "T1098" if "authorized_keys" in path else "T1543",
                        "details": {"sha256": meta[0], "size": meta[2]},
                        "raw_log": f"FIM CREATED {path} sha256={meta[0]}",
                    })
                elif baseline[path][0] != meta[0]:
                    sev = "critical" if ("authorized_keys" in path or path in self.CRITICAL_FILES) else "high"
                    self.writer.emit({
                        "category": "fim",
                        "event_type": "fim_modified",
                        "severity": sev,
                        "title": f"Изменён критичный файл: {path}",
                        "summary": f"Старый хэш: {baseline[path][0][:12]}… → Новый: {meta[0][:12]}…",
                        "file_path": path,
                        "mitre_tactic": "Persistence",
                        "mitre_technique": "T1098" if "authorized_keys" in path else "T1053",
                        "details": {"old_sha256": baseline[path][0], "new_sha256": meta[0], "size": meta[2]},
                        "raw_log": f"FIM MODIFIED {path} old={baseline[path][0]} new={meta[0]}",
                    })
            for path in baseline:
                if path not in current:
                    self.writer.emit({
                        "category": "fim",
                        "event_type": "fim_deleted",
                        "severity": "high",
                        "title": f"Удалён критичный файл: {path}",
                        "summary": f"Предыдущий SHA-256: {baseline[path][0][:16]}…",
                        "file_path": path,
                        "mitre_tactic": "Defense Evasion",
                        "mitre_technique": "T1070",
                        "raw_log": f"FIM DELETED {path}",
                    })
            baseline = current


class DockerCollector(threading.Thread):
    INTERESTING = {"start", "stop", "die", "create", "destroy", "exec_create", "exec_start"}

    def __init__(self, writer, cfg):
        super().__init__(daemon=True, name="docker")
        self.writer = writer
        self.cfg = cfg

    def run(self):
        while not STOP_EVENT.is_set():
            proc = None
            try:
                proc = subprocess.Popen(
                    ["docker", "events", "--filter", "type=container", "--format", "{{json .}}"],
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1,
                )
                for line in proc.stdout:
                    if STOP_EVENT.is_set():
                        break
                    try:
                        ev = json.loads(line)
                    except Exception:
                        continue
                    action = str(ev.get("Action") or ev.get("status") or "")
                    base_action = action.split(":", 1)[0]
                    if base_action not in self.INTERESTING:
                        continue
                    actor = ev.get("Actor") or {}
                    attrs = actor.get("Attributes") or {}
                    cname = attrs.get("name") or (ev.get("id") or "")[:12]
                    sev = "medium" if base_action in ("exec_create", "exec_start", "die") else "info"
                    self.writer.emit({
                        "category": "docker",
                        "event_type": "docker_event",
                        "severity": sev,
                        "title": f"Docker {base_action}: {cname}",
                        "summary": action[:240],
                        "process_name": "dockerd",
                        "mitre_tactic": "Execution" if "exec" in base_action else None,
                        "mitre_technique": "T1609" if "exec" in base_action else None,
                        "details": {"container": cname, "action": action, "image": attrs.get("image")},
                        "raw_log": line.strip(),
                    })
            except FileNotFoundError:
                STOP_EVENT.wait(60)
            except Exception:
                STOP_EVENT.wait(10)
            finally:
                if proc and proc.poll() is None:
                    proc.terminate()


class SystemdCollector(threading.Thread):
    CLAMAV_FOUND_RE = re.compile(r"^(?:[A-Z][a-z]{2}\s+\w+\s+\d+\s+[\d:]+\s+\d+\s*->\s*)?(/\S+):\s+([^\s]+)\s+FOUND\b")

    def __init__(self, writer, cfg):
        super().__init__(daemon=True, name="systemd")
        self.writer = writer
        self.cfg = cfg

    def _parse_clamav_line(self, line):
        s = (line or "").strip()
        if not s or "FOUND" not in s:
            return
        m = self.CLAMAV_FOUND_RE.search(s)
        if not m:
            m = re.search(r"(\S+):\s+([^\s]+)\s+FOUND\b", s)
        if not m:
            return
        file_path, sig = m.group(1), m.group(2)
        self.writer.emit({
            "category": "malware",
            "event_type": "clamav_malware_found",
            "severity": "critical",
            "title": f"ClamAV обнаружил угрозу: {sig}",
            "summary": f"Файл: {file_path}, сигнатура: {sig}",
            "file_path": file_path,
            "process_name": "clamav",
            "mitre_tactic": "Execution",
            "mitre_technique": "T1204",
            "details": {"signature": sig, "file_path": file_path},
            "raw_log": s[:1500],
        })

    def _tail_clamav(self):
        log_paths = ["/var/log/clamav/clamav.log", "/var/log/clamav/freshclam.log"]
        handles = {}
        while not STOP_EVENT.is_set():
            for p in log_paths:
                if p not in handles and os.path.isfile(p):
                    try:
                        fh = open(p, "r", encoding="utf-8", errors="replace")
                        fh.seek(0, os.SEEK_END)
                        handles[p] = (fh, os.stat(p).st_ino)
                    except Exception:
                        pass
            for p in list(handles.keys()):
                fh, ino = handles[p]
                try:
                    for _ in range(200):
                        line = fh.readline()
                        if not line:
                            break
                        self._parse_clamav_line(line)
                    if not os.path.exists(p) or os.stat(p).st_ino != ino:
                        fh.close()
                        handles.pop(p, None)
                except Exception:
                    try:
                        fh.close()
                    except Exception:
                        pass
                    handles.pop(p, None)
            STOP_EVENT.wait(3)

    def _tail_clamav_journal(self):
        while not STOP_EVENT.is_set():
            proc = None
            try:
                proc = subprocess.Popen(
                    ["journalctl", "-u", "clamav-daemon*", "-u", "clamd*", "-t", "clamd", "-t", "clamscan", "-n", "0", "-f", "-o", "cat"],
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1,
                )
                for line in proc.stdout:
                    if STOP_EVENT.is_set():
                        break
                    self._parse_clamav_line(line)
            except Exception:
                STOP_EVENT.wait(15)
            finally:
                if proc and proc.poll() is None:
                    proc.terminate()

    def run(self):
        threading.Thread(target=self._tail_clamav, daemon=True, name="clamav-file").start()
        threading.Thread(target=self._tail_clamav_journal, daemon=True, name="clamav-journal").start()
        while not STOP_EVENT.is_set():
            proc = None
            try:
                proc = subprocess.Popen(
                    ["journalctl", "-t", "systemd", "-n", "0", "-f", "-o", "cat"],
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1,
                )
                for line in proc.stdout:
                    if STOP_EVENT.is_set():
                        break
                    s = line.strip()
                    if "dementia-sirena" in s:
                        continue
                    if any(k in s for k in ("Failed with result", "Entered failed state", "Started ", "Stopped ")):
                        failed = "failed" in s.lower()
                        self.writer.emit({
                            "category": "systemd",
                            "event_type": "systemd_event",
                            "severity": "medium" if failed else "info",
                            "title": "Сбой службы systemd" if failed else "Изменение состояния службы systemd",
                            "summary": s[:240],
                            "process_name": "systemd",
                            "raw_log": s,
                        })
            except Exception:
                STOP_EVENT.wait(15)
            finally:
                if proc and proc.poll() is None:
                    proc.terminate()


class WebWordPressCollector(threading.Thread):
    LOG_GLOBS = [
        "/var/log/nginx/*access*.log",
        "/var/log/nginx/*error*.log",
        "/var/log/apache2/*access*.log",
        "/var/log/apache2/*error*.log",
        "/var/log/httpd/*access*.log",
        "/var/log/httpd/*error*.log",
        "/var/log/caddy/*.log",
        "/opt/dementia-caddy/data/*.log",
        "/var/log/traefik/*.log",
        "/var/log/haproxy*.log",
        "/var/log/php*-fpm*.log",
        "/var/log/php-fpm/*.log",
        "/var/log/modsec_audit.log",
        "/var/log/apache2/modsec_audit.log",
        "/var/log/nginx/modsec_audit.log",
    ]
    WP_ROOT_GLOBS = [
        "/var/www/*",
        "/var/www/*/public_html",
        "/var/www/*/html",
        "/srv/www/*",
        "/home/*/public_html",
    ]
    ACCESS_RE = re.compile(r'^(\S+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"([A-Z]+)\s+([^"\s]+)\s+[^"]*"\s+(\d{3})\s+\S+(?:\s+"[^"]*"\s+"([^"]*)")?')
    HAPROXY_RE = re.compile(r'([0-9a-fA-F.:]+):\d+\s+\[[^\]]+\]\s+\S+\s+\S+\s+\S+\s+(\d{3})\s+\d+.*"([A-Z]+)\s+([^"\s]+)\s+HTTP/')
    MODSEC_RE = re.compile(r'ModSecurity:\s*(Access denied with code \d+|Warning\.)', re.I)
    SQLI_RE = re.compile(r"(?:union[\s+%20]+select|information_schema|sleep\(\d+\)|benchmark\(|'\s*or\s*'1'\s*=\s*'1|%27\s*or\s*%271)", re.I)
    TRAVERSAL_RE = re.compile(r"(?:\.\./\.\./|%2e%2e%2f|%2e%2e/|/etc/passwd|/etc/shadow|/proc/self/environ)", re.I)
    RCE_RE = re.compile(r"(?:\$\{jndi:|%24%7bjndi:|eval\(|system\(|passthru\(|shell_exec\(|php://input|expect://|cmd=|shell\.php|c99\.php|r57\.php)", re.I)
    XSS_RE = re.compile(r"(?:<script|%3cscript|javascript:|onerror=|onload=)", re.I)
    SENSITIVE_RE = re.compile(r"(?:wp-config\.php(?:\.bak|\.old|\.save|~)?|/\.env(?:\.|$)|/\.git/(?:config|HEAD)|/phpmyadmin|/adminer(?:\.php)?|/vendor/phpunit|/cgi-bin/)", re.I)
    SCANNER_UA_RE = re.compile(r"(?:sqlmap|nikto|wpscan|nuclei|masscan|nmap|zgrab|acunetix|dirbuster|gobuster|ffuf|hydra|wfuzz)", re.I)

    def __init__(self, writer, cfg):
        super().__init__(daemon=True, name="web-wp")
        self.writer = writer
        self.cfg = cfg
        self._agg_lock = threading.Lock()
        self._agg = {}

    def _record_agg(self, key, category, event_type, ip, title, detail, raw, threshold, severity, tactic, technique):
        if ip and is_ignored_ip(ip, self.cfg):
            return
        now = time.time()
        with self._agg_lock:
            b = self._agg.get(key)
            if not b:
                self._agg[key] = {
                    "t": now, "category": category, "event_type": event_type, "ip": ip,
                    "title": title, "samples": {detail} if detail else set(), "count": 1,
                    "threshold": threshold, "severity": severity, "tactic": tactic,
                    "technique": technique, "raw": raw,
                }
            else:
                b["count"] += 1
                if detail and len(b["samples"]) < 10:
                    b["samples"].add(detail)

    def _flush_loop(self):
        while not STOP_EVENT.is_set():
            STOP_EVENT.wait(20)
            now = time.time()
            ready = []
            with self._agg_lock:
                for k in list(self._agg.keys()):
                    if now - self._agg[k]["t"] >= 18:
                        ready.append(self._agg.pop(k))
            for item in ready:
                if item["count"] < item["threshold"]:
                    continue
                samples = sorted(item["samples"])[:6]
                self.writer.emit({
                    "category": item["category"],
                    "event_type": item["event_type"],
                    "severity": item["severity"],
                    "title": f"{item['title']} ({item['count']}x)",
                    "summary": f"IP {item['ip']} -> {', '.join(samples)}" if samples else f"IP {item['ip']}",
                    "src_ip": item["ip"],
                    "process_name": "web",
                    "mitre_tactic": item["tactic"],
                    "mitre_technique": item["technique"],
                    "count": item["count"],
                    "details": {"samples": samples},
                    "raw_log": item["raw"][:1500],
                })

    def _analyze_http(self, ip, method, uri, status, ua, raw):
        ip = normalize_ip(ip)
        if not ip or is_ignored_ip(ip, self.cfg):
            return
        uri_l = uri.lower()

        if "/wp-login.php" in uri_l and method == "POST":
            self._record_agg(("wp_login", ip), "wordpress", "wp_login_bruteforce", ip, "Перебор входа WordPress (wp-login.php)", uri[:120], raw, 5, "high", "Credential Access", "T1110")
            return
        if "/xmlrpc.php" in uri_l and method == "POST":
            self._record_agg(("wp_xmlrpc", ip), "wordpress", "wp_xmlrpc_abuse", ip, "Атака на WordPress xmlrpc.php", uri[:120], raw, 5, "high", "Credential Access", "T1110")
            return
        if "/wp-json/wp/v2/users" in uri_l or "?author=" in uri_l:
            self._record_agg(("wp_enum", ip), "wordpress", "wp_user_enum", ip, "Перечисление пользователей WordPress", uri[:120], raw, 1, "medium", "Discovery", "T1087")
            return
        if self.RCE_RE.search(uri):
            self.writer.emit({
                "category": "web", "event_type": "web_rce", "severity": "critical",
                "title": f"Попытка RCE / WebShell ({ip})", "summary": f"{method} {uri[:220]} (HTTP {status})",
                "src_ip": ip, "process_name": "web", "mitre_tactic": "Initial Access", "mitre_technique": "T1190",
                "details": {"method": method, "uri": uri[:400], "status": status, "ua": ua[:200]}, "raw_log": raw[:1500],
            })
            return
        if self.SQLI_RE.search(uri):
            self.writer.emit({
                "category": "web", "event_type": "web_sqli", "severity": "high",
                "title": f"Попытка SQL-инъекции ({ip})", "summary": f"{method} {uri[:220]} (HTTP {status})",
                "src_ip": ip, "process_name": "web", "mitre_tactic": "Initial Access", "mitre_technique": "T1190",
                "details": {"method": method, "uri": uri[:400], "status": status, "ua": ua[:200]}, "raw_log": raw[:1500],
            })
            return
        if self.TRAVERSAL_RE.search(uri):
            self.writer.emit({
                "category": "web", "event_type": "web_traversal", "severity": "high",
                "title": f"Попытка Path Traversal ({ip})", "summary": f"{method} {uri[:220]} (HTTP {status})",
                "src_ip": ip, "process_name": "web", "mitre_tactic": "Initial Access", "mitre_technique": "T1190",
                "details": {"method": method, "uri": uri[:400], "status": status, "ua": ua[:200]}, "raw_log": raw[:1500],
            })
            return
        if self.SENSITIVE_RE.search(uri):
            cat = "wordpress" if "wp-config" in uri_l else "web"
            self._record_agg(("web_sens", ip), cat, "web_sensitive_probe", ip, "Поиск чувствительных файлов (.env/.git/wp-config)", uri[:120], raw, 2, "high", "Discovery", "T1083")
            return
        if ua and self.SCANNER_UA_RE.search(ua):
            self._record_agg(("web_scan_ua", ip), "web", "web_scanner", ip, "Активность веб-сканера уязвимостей", ua[:100], raw, 2, "medium", "Reconnaissance", "T1595")
            return
        if self.XSS_RE.search(uri):
            self._record_agg(("web_xss", ip), "web", "web_xss", ip, "Попытка XSS-инъекции", uri[:120], raw, 2, "medium", "Initial Access", "T1190")
            return
        if status in (403, 404) and ("/wp-" in uri_l or uri_l.endswith(".php")):
            self._record_agg(("web_404", ip), "wordpress" if "/wp-" in uri_l else "web", "web_dirbust", ip, "Массовое сканирование путей/плагинов (404/403)", uri[:120], raw, 15, "medium", "Reconnaissance", "T1595")

    def _parse_log_line(self, line):
        s = line.strip()
        if not s:
            return
        # ModSecurity / WAF
        if self.MODSEC_RE.search(s):
            ip_m = re.search(r'(?:\[client\s+|client:\s*)([0-9a-fA-F.:]+)', s)
            id_m = re.search(r'\[id\s+"([^"]+)"\]', s)
            msg_m = re.search(r'\[msg\s+"([^"]+)"\]', s)
            uri_m = re.search(r'\[uri\s+"([^"]+)"\]', s)
            ip = normalize_ip(ip_m.group(1)) if ip_m else None
            if not (ip and is_ignored_ip(ip, self.cfg)):
                rule_id = id_m.group(1) if id_m else ""
                rule_msg = msg_m.group(1) if msg_m else "WAF заблокировал запрос"
                uri = uri_m.group(1) if uri_m else ""
                self.writer.emit({
                    "category": "waf",
                    "event_type": "waf_blocked",
                    "severity": "high",
                    "title": f"ModSecurity WAF: {rule_msg}" + (f" (#{rule_id})" if rule_id else ""),
                    "summary": f"IP: {ip or '—'}, URI: {uri[:200] or '—'}",
                    "src_ip": ip,
                    "process_name": "modsecurity",
                    "mitre_tactic": "Initial Access",
                    "mitre_technique": "T1190",
                    "details": {"rule_id": rule_id, "rule_msg": rule_msg, "uri": uri[:400]},
                    "raw_log": s[:1500],
                })
            return
        # JSON logs: Caddy & Traefik
        if s.startswith("{"):
            try:
                j = json.loads(s)
                if "ClientHost" in j or "RequestPath" in j:
                    raw_client = j.get("ClientHost") or ""
                    if not raw_client:
                        ca = str(j.get("ClientAddr") or "")
                        if ca.startswith("[") and "]:" in ca:
                            raw_client = ca.rsplit("]:", 1)[0].lstrip("[")
                        elif ":" in ca:
                            raw_client = ca.rsplit(":", 1)[0]
                        else:
                            raw_client = ca
                    ip = raw_client
                    uri = j.get("RequestPath") or ""
                    method = j.get("RequestMethod") or "GET"
                    status = int(j.get("DownstreamStatus") or j.get("OriginStatus") or 0)
                    ua = str(j.get("request_User-Agent") or "")
                    if ip and uri:
                        self._analyze_http(ip, method, uri, status, ua, s)
                    return
                req = j.get("request") or {}
                ip = req.get("remote_ip") or req.get("client_ip") or j.get("remote_ip")
                uri = req.get("uri") or j.get("uri") or ""
                method = req.get("method") or "GET"
                status = int(j.get("status") or 0)
                hdrs = req.get("headers") or {}
                ua_list = hdrs.get("User-Agent") or hdrs.get("user-agent") or []
                ua = ua_list[0] if isinstance(ua_list, list) and ua_list else str(ua_list or "")
                if ip and uri:
                    self._analyze_http(ip, method, uri, status, ua, s)
            except Exception:
                pass
            return
        # Nginx / Apache CLF access log
        m = self.ACCESS_RE.match(s)
        if m:
            self._analyze_http(m.group(1), m.group(2), m.group(3), int(m.group(4)), m.group(5) or "", s)
            return
        # HAProxy HTTP access log
        hm = self.HAPROXY_RE.search(s)
        if hm:
            self._analyze_http(hm.group(1), hm.group(3), hm.group(4), int(hm.group(2)), "", s)
            return
        # Nginx / Apache error.log & PHP-FPM
        s_l = s.lower()
        if "limiting requests, excess:" in s_l or "limiting connections" in s_l:
            ip_m = re.search(r'client:\s*([0-9a-fA-F.:]+)', s)
            ip = normalize_ip(ip_m.group(1)) if ip_m else None
            if ip:
                self._record_agg(("web_rl", ip), "web", "web_rate_limited", ip, "Срабатывание rate-limit веб-сервера", s[:120], s, 3, "medium", "Impact", "T1499")
            return
        if ("was not found in" in s_l or "password mismatch" in s_l or "authentication failure" in s_l) and ("client:" in s_l or "[client " in s_l):
            ip_m = re.search(r'(?:client:\s*|\[client\s+)([0-9a-fA-F.:]+)', s)
            ip = normalize_ip(ip_m.group(1)) if ip_m else None
            if ip:
                self._record_agg(("web_auth", ip), "web", "web_auth_failed", ip, "Перебор HTTP Basic Auth", s[:120], s, 3, "high", "Credential Access", "T1110")
            return
        if any(tok in s_l for tok in ("php fatal error:", "upstream prematurely closed", "connect() failed (111: connection refused)", "child ", "segfault")) and ("php" in s_l or "fpm" in s_l or "upstream" in s_l):
            if "child " in s_l and "exited on signal" not in s_l and "segfault" not in s_l:
                return
            self._record_agg(("web_err", "local"), "web", "web_upstream_crash", None, "Ошибки PHP-FPM / upstream веб-сервера", s[:120], s, 3, "medium", "Impact", "T1499")

    def _wp_fim_loop(self):
        baseline_files = {}
        baseline_uploads = {}
        first = True
        while not STOP_EVENT.is_set():
            cur_files = {}
            cur_uploads = {}
            for root_glob in self.WP_ROOT_GLOBS:
                for root in glob.glob(root_glob):
                    wp_cfg = os.path.join(root, "wp-config.php")
                    if not os.path.isfile(wp_cfg):
                        continue
                    watch_list = [wp_cfg, os.path.join(root, ".htaccess")]
                    watch_list.extend(glob.glob(os.path.join(root, "wp-content/themes/*/functions.php")))
                    for p in watch_list:
                        if os.path.isfile(p):
                            try:
                                with open(p, "rb") as fh:
                                    h = hashlib.sha256(fh.read()).hexdigest()
                                cur_files[p] = h
                            except Exception:
                                pass
                    uploads_dir = os.path.join(root, "wp-content", "uploads")
                    if os.path.isdir(uploads_dir):
                        for dirpath, _dirs, files in os.walk(uploads_dir):
                            for fn in files:
                                if fn.lower().endswith((".php", ".phtml", ".phar", ".php5")):
                                    full = os.path.join(dirpath, fn)
                                    cur_uploads[full] = True
            if not first:
                for p, h in cur_files.items():
                    if p in baseline_files and baseline_files[p] != h:
                        self.writer.emit({
                            "category": "wordpress", "event_type": "fim_modified", "severity": "critical",
                            "title": f"Изменён файл WordPress: {p}",
                            "summary": f"SHA-256 изменился ({baseline_files[p][:12]}… → {h[:12]}…)",
                            "file_path": p, "mitre_tactic": "Persistence", "mitre_technique": "T1505.003",
                            "raw_log": f"WP FIM MODIFIED {p}",
                        })
                for p in cur_uploads:
                    if p not in baseline_uploads:
                        self.writer.emit({
                            "category": "wordpress", "event_type": "wp_php_in_uploads", "severity": "critical",
                            "title": f"Обнаружен PHP-файл в wp-content/uploads: {os.path.basename(p)}",
                            "summary": f"Возможный веб-шелл WordPress: {p}",
                            "file_path": p, "mitre_tactic": "Persistence", "mitre_technique": "T1505.003",
                            "raw_log": f"WP UPLOAD PHP {p}",
                        })
            baseline_files = cur_files
            baseline_uploads = cur_uploads
            first = False
            STOP_EVENT.wait(30)

    def run(self):
        threading.Thread(target=self._flush_loop, daemon=True, name="web-flush").start()
        threading.Thread(target=self._wp_fim_loop, daemon=True, name="wp-fim").start()
        handles = {}
        while not STOP_EVENT.is_set():
            found = set()
            for pat in self.LOG_GLOBS:
                for p in glob.glob(pat):
                    if os.path.isfile(p):
                        found.add(p)
            for p in found:
                if p not in handles:
                    try:
                        fh = open(p, "r", encoding="utf-8", errors="replace")
                        fh.seek(0, os.SEEK_END)
                        handles[p] = (fh, os.fstat(fh.fileno()).st_ino)
                    except Exception:
                        continue
            for p in list(handles.keys()):
                fh, ino = handles[p]
                try:
                    for _ in range(300):
                        line = fh.readline()
                        if not line:
                            break
                        self._parse_log_line(line)
                    if not os.path.exists(p) or os.stat(p).st_ino != ino:
                        fh.close()
                        handles.pop(p, None)
                except Exception:
                    try:
                        fh.close()
                    except Exception:
                        pass
                    handles.pop(p, None)
            STOP_EVENT.wait(2)


class ServiceAuthCollector(threading.Thread):
    def __init__(self, writer, cfg):
        super().__init__(daemon=True, name="services-auth")
        self.writer = writer
        self.cfg = cfg
        self._agg_lock = threading.Lock()
        self._agg = {}

    def _record(self, key, category, event_type, ip, user, proc_name, title, raw, threshold=5):
        ip_n = normalize_ip(ip) if ip else None
        if ip_n and is_ignored_ip(ip_n, self.cfg):
            return
        now = time.time()
        with self._agg_lock:
            b = self._agg.get(key)
            if not b:
                self._agg[key] = {
                    "t": now, "category": category, "event_type": event_type, "ip": ip_n,
                    "users": {user} if user else set(), "proc": proc_name, "title": title,
                    "count": 1, "threshold": threshold, "raw": raw,
                }
            else:
                b["count"] += 1
                if user:
                    b["users"].add(user)

    def _flush_loop(self):
        while not STOP_EVENT.is_set():
            STOP_EVENT.wait(20)
            now = time.time()
            ready = []
            with self._agg_lock:
                for k in list(self._agg.keys()):
                    if now - self._agg[k]["t"] >= 18:
                        ready.append(self._agg.pop(k))
            for item in ready:
                if item["count"] < item["threshold"]:
                    continue
                users = sorted(item["users"])[:8]
                self.writer.emit({
                    "category": item["category"],
                    "event_type": item["event_type"],
                    "severity": "high" if item["count"] >= item["threshold"] * 2 else "medium",
                    "title": f"{item['title']} ({item['count']}x)",
                    "summary": f"IP: {item['ip'] or 'local'}, пользователи: {', '.join(users) if users else '—'}",
                    "src_ip": item["ip"],
                    "username": users[0] if users else None,
                    "process_name": item["proc"],
                    "mitre_tactic": "Credential Access",
                    "mitre_technique": "T1110",
                    "count": item["count"],
                    "details": {"users": users},
                    "raw_log": item["raw"][:1500],
                })

    def _parse_service_line(self, unit, msg):
        if not msg:
            return
        u_l = (unit or "").lower()
        m_l = msg.lower()
        # MongoDB (JSON или текст)
        if "mongo" in u_l or ("scram-sha" in m_l and "authentication failed" in m_l) or ('"authentication failed"' in m_l and '"attr"' in m_l):
            if "authentication failed" in m_l or "unauthorized" in m_l:
                ip = None
                usr = None
                if msg.lstrip().startswith("{"):
                    try:
                        j = json.loads(msg)
                        attr = j.get("attr") or {}
                        remote = str(attr.get("remote") or attr.get("client") or "")
                        if remote:
                            ip = remote.rsplit(":", 1)[0].strip("[]")
                        usr = attr.get("principalName") or attr.get("user")
                    except Exception:
                        pass
                if not ip:
                    ip_m = re.search(r"(?:from|remote[=:\s]+)\s*([0-9a-fA-F.:]+)", msg)
                    ip = ip_m.group(1) if ip_m else None
                if not usr:
                    usr_m = re.search(r"(?:principalName|user)[=:\s\"']+([a-zA-Z0-9._-]+)", msg, re.I)
                    usr = usr_m.group(1) if usr_m else None
                self._record(("db_auth", "mongodb", ip or "local"), "database", "db_auth_failed", ip, usr, "mongodb", "Ошибки аутентификации mongodb", msg, threshold=3)
                return
        # ClickHouse
        if "clickhouse" in u_l or "authentication_failed" in m_l or "authentication failed: password is incorrect" in m_l:
            if any(tok in m_l for tok in ("authentication failed", "authentication_failed", "access_denied", "wrong password")):
                ip_m = re.search(r"(?:client|from|ip|address)[=:\s]+([0-9a-fA-F.:]+)", msg, re.I)
                usr_m = re.search(r"(?:user|for)\s+['\"]?([a-zA-Z0-9._-]+)['\"]?", msg, re.I)
                ip = ip_m.group(1) if ip_m else None
                usr = usr_m.group(1) if usr_m else None
                self._record(("db_auth", "clickhouse", ip or "local"), "database", "db_auth_failed", ip, usr, "clickhouse", "Ошибки аутентификации clickhouse", msg, threshold=3)
                return
        # PostgreSQL / MySQL / MariaDB / Redis
        if "password authentication failed for user" in m_l or "access denied for user" in m_l or "wrongpass" in m_l or "noauth authentication required" in m_l:
            ip_m = re.search(r"(?:from|@'|client=)\s*([0-9a-fA-F.:]+)", msg)
            usr_m = re.search(r"user\s+['\"]?([a-zA-Z0-9._-]+)['\"]?", msg, re.I)
            svc = "postgresql" if "postgres" in u_l else ("redis" if "redis" in u_l else "mysql")
            ip = ip_m.group(1) if ip_m else None
            usr = usr_m.group(1) if usr_m else None
            self._record(("db_auth", svc, ip or "local"), "database", "db_auth_failed", ip, usr, svc, f"Ошибки аутентификации {svc}", msg, threshold=3)
            return
        # FTP: vsftpd / ProFTPD / Pure-FTPd
        if any(tok in u_l for tok in ("vsftpd", "proftpd", "pure-ftpd")) or "fail login: client" in m_l:
            if any(tok in m_l for tok in ("fail login", "authentication failed", "login failed", "no such user", "incorrect password")):
                ip_m = re.search(r'Client\s+"([0-9a-fA-F.:]+)"', msg) or re.search(r'(?:\[|@|from\s+)(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F]*:[0-9a-fA-F:]+)', msg)
                usr_m = re.search(r'(?:USER\s+|for user\s+\[?|\]\s+\[)([a-zA-Z0-9._-]+)', msg)
                ip = ip_m.group(1) if ip_m else None
                usr = usr_m.group(1) if usr_m else None
                svc = "vsftpd" if "vsftpd" in u_l or "fail login" in m_l else ("proftpd" if "proftpd" in u_l else "pure-ftpd")
                self._record(("ftp_auth", svc, ip or "local"), "ftp", "ftp_auth_failed", ip, usr, svc, f"Перебор FTP-аутентификации ({svc})", msg, threshold=5)
                return
        # Postfix / Dovecot / Stalwart Mail
        if "sasl" in m_l and "authentication failed" in m_l or ("dovecot" in u_l and "auth failed" in m_l) or ("stalwart" in u_l and "authentication failed" in m_l):
            ip_m = re.search(r"(?:rip=|\[|ip=)([0-9a-fA-F.:]+)", msg)
            usr_m = re.search(r"(?:user=|sasl_username=|account=)<?([^>,\s]+)", msg)
            ip = ip_m.group(1) if ip_m else None
            usr = usr_m.group(1) if usr_m else None
            svc = unit or "mail"
            self._record(("mail_auth", ip or "local"), "mail", "mail_auth_failed", ip, usr, svc, f"Перебор почтовой аутентификации ({svc})", msg, threshold=5)

    def _tail_service_files(self):
        file_map = [
            ("/var/log/mongodb/mongod.log", "mongod"),
            ("/var/log/clickhouse-server/clickhouse-server.err.log", "clickhouse-server"),
            ("/var/log/vsftpd.log", "vsftpd"),
            ("/var/log/proftpd/proftpd.log", "proftpd"),
        ]
        handles = {}
        while not STOP_EVENT.is_set():
            for p, svc in file_map:
                if p not in handles and os.path.isfile(p):
                    try:
                        fh = open(p, "r", encoding="utf-8", errors="replace")
                        fh.seek(0, os.SEEK_END)
                        handles[p] = (fh, os.stat(p).st_ino, svc)
                    except Exception:
                        pass
            for p in list(handles.keys()):
                fh, ino, svc = handles[p]
                try:
                    for _ in range(200):
                        line = fh.readline()
                        if not line:
                            break
                        self._parse_service_line(svc, line.strip())
                    if not os.path.exists(p) or os.stat(p).st_ino != ino:
                        fh.close()
                        handles.pop(p, None)
                except Exception:
                    try:
                        fh.close()
                    except Exception:
                        pass
                    handles.pop(p, None)
            STOP_EVENT.wait(3)

    def run(self):
        threading.Thread(target=self._flush_loop, daemon=True, name="svc-flush").start()
        threading.Thread(target=self._tail_service_files, daemon=True, name="svc-files").start()
        while not STOP_EVENT.is_set():
            proc = None
            try:
                cmd = [
                    "journalctl", "-n", "0", "-f", "-o", "json",
                    "-u", "postgresql*", "-u", "mysql*", "-u", "mariadb*", "-u", "redis*",
                    "-u", "mongod*", "-u", "mongodb*", "-u", "clickhouse-server*",
                    "-u", "vsftpd*", "-u", "proftpd*", "-u", "pure-ftpd*",
                    "-u", "postfix*", "-u", "dovecot*", "-u", "stalwart*",
                    "-t", "postfix/smtpd", "-t", "dovecot", "-t", "postgres", "-t", "mysqld", "-t", "redis-server",
                    "-t", "mongod", "-t", "clickhouse-server", "-t", "vsftpd", "-t", "proftpd", "-t", "pure-ftpd",
                ]
                proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)
                for line in proc.stdout:
                    if STOP_EVENT.is_set():
                        break
                    try:
                        entry = json.loads(line)
                        unit = entry.get("SYSLOG_IDENTIFIER") or entry.get("_SYSTEMD_UNIT") or ""
                        msg = entry.get("MESSAGE") or ""
                        if isinstance(msg, list):
                            msg = bytes(msg).decode("utf-8", errors="replace")
                        self._parse_service_line(str(unit), str(msg))
                    except Exception:
                        continue
            except Exception:
                STOP_EVENT.wait(15)
            finally:
                if proc and proc.poll() is None:
                    proc.terminate()
            STOP_EVENT.wait(5)


def _extract_ip_from_text(text):
    m_v4 = re.search(r"(?:from\s+|remote[_a-z]*[=:\s\"']+|client[_a-z]*[=:\s\"']+|peer[=:\s\"']+|ip[=:\s\"']+|rip=|\[)(\d{1,3}(?:\.\d{1,3}){3})\b", text, re.I)
    if m_v4:
        return normalize_ip(m_v4.group(1))
    m_v6 = re.search(r"\[([0-9a-fA-F:]{3,})\]", text)
    if m_v6:
        return normalize_ip(m_v6.group(1))
    m2 = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", text)
    return normalize_ip(m2.group(1)) if m2 else None


class _DockerLogMixin:
    def _discover_containers(self, pattern):
        try:
            out = subprocess.check_output(
                ["docker", "ps", "--format", "{{.ID}}\t{{.Names}}\t{{.Image}}"],
                stderr=subprocess.DEVNULL, text=True, timeout=10,
            )
        except Exception:
            return []
        found = []
        for raw in out.splitlines():
            parts = raw.split("\t")
            if len(parts) < 3:
                continue
            cid, name, image = parts[0].strip(), parts[1].strip(), parts[2].strip()
            if pattern.search(name) or pattern.search(image):
                found.append((cid, name, image))
        return found

    def _tail_container(self, cid, name, image, on_line, active_set):
        proc = None
        try:
            proc = subprocess.Popen(
                ["docker", "logs", "--since", "1s", "-f", cid],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
            )
            for line in proc.stdout:
                if STOP_EVENT.is_set():
                    break
                on_line(name, image, line.strip())
        except Exception:
            pass
        finally:
            if proc and proc.poll() is None:
                proc.terminate()
            active_set.discard(cid)


class VpnProxyCollector(threading.Thread, _DockerLogMixin):
    CONTAINER_RE = re.compile(r"(?:xray|vless|amnezia-?awg|wireguard|caddy|traefik|haproxy)", re.I)
    XRAY_LOG_GLOBS = ["/var/log/xray/*.log", "/opt/dementia-vless/*.log"]

    def __init__(self, writer, cfg, web_collector=None):
        super().__init__(daemon=True, name="vpn-proxy")
        self.writer = writer
        self.cfg = cfg
        self.web_collector = web_collector
        self._agg_lock = threading.Lock()
        self._agg = {}

    def _record(self, key, category, event_type, ip, proc_name, title, raw, threshold=5, severity="medium", tactic="Reconnaissance", technique="T1595"):
        ip_n = normalize_ip(ip) if ip else None
        if ip_n and is_ignored_ip(ip_n, self.cfg):
            return
        now = time.time()
        with self._agg_lock:
            b = self._agg.get(key)
            if not b:
                self._agg[key] = {
                    "t": now, "category": category, "event_type": event_type, "ip": ip_n,
                    "proc": proc_name, "title": title, "count": 1, "threshold": threshold,
                    "severity": severity, "tactic": tactic, "technique": technique, "raw": raw,
                }
            else:
                b["count"] += 1

    def _flush_buckets(self, force=False):
        now = time.time()
        ready = []
        with self._agg_lock:
            for k in list(self._agg.keys()):
                if force or now - self._agg[k]["t"] >= 18:
                    ready.append(self._agg.pop(k))
        for item in ready:
            if item["count"] < item["threshold"]:
                continue
            sev = "high" if (item["severity"] == "high" or item["count"] >= item["threshold"] * 2) else item["severity"]
            self.writer.emit({
                "category": item["category"],
                "event_type": item["event_type"],
                "severity": sev,
                "title": f"{item['title']} ({item['count']}x)",
                "summary": f"IP: {item['ip'] or 'local'} — {item['raw'][:180]}",
                "src_ip": item["ip"],
                "process_name": item["proc"],
                "mitre_tactic": item["tactic"],
                "mitre_technique": item["technique"],
                "count": item["count"],
                "raw_log": item["raw"][:1500],
            })

    def _flush_loop(self):
        while not STOP_EVENT.is_set():
            STOP_EVENT.wait(20)
            self._flush_buckets()

    def _parse_vpn_line(self, service, line):
        s = (line or "").strip()
        if not s:
            return
        svc_l = (service or "").lower()
        s_l = s.lower()

        # Xray / VLESS + Reality
        if "xray" in svc_l or "vless" in svc_l:
            if "failed to start" in s_l or "panic:" in s_l:
                self.writer.emit({
                    "category": "vpn",
                    "event_type": "xray_error",
                    "severity": "medium",
                    "title": f"Критическая ошибка Xray ({service})",
                    "summary": s[:240],
                    "process_name": "xray",
                    "raw_log": s[:1500],
                })
                return
            if any(tok in s_l for tok in ("invalid user", "rejected proxy", "authentication failed")):
                ip = _extract_ip_from_text(s)
                self._record(("xray_auth", ip or "local"), "vpn", "xray_auth_failed", ip, "xray", "Ошибки аутентификации Xray/VLESS", s, threshold=3, severity="high", tactic="Credential Access", technique="T1110")
                return
            if any(tok in s_l for tok in ("invalid request", "not a valid tls", "reality", "shortid", "failed to process outbound", "rejected")):
                ip = _extract_ip_from_text(s)
                if ip:
                    self._record(("xray_probe", ip), "vpn", "xray_reality_probe", ip, "xray", "Зондирование Xray/VLESS Reality", s, threshold=5, severity="medium", tactic="Reconnaissance", technique="T1595")
                return

        # AmneziaWG / WireGuard container logs
        if "awg" in svc_l or "wireguard" in svc_l:
            if any(tok in s_l for tok in ("invalid handshake", "handshake did not complete", "invalid mac", "unallowed src ip")):
                ip = _extract_ip_from_text(s)
                if ip:
                    self._record(("awg_hs", ip), "vpn", "vpn_handshake_invalid", ip, "amneziawg", "Некорректные handshake AmneziaWG/WireGuard", s, threshold=5, severity="medium", tactic="Reconnaissance", technique="T1595")
                return

        # Caddy / Traefik / HAProxy in Docker
        if any(tok in svc_l for tok in ("caddy", "traefik", "haproxy")):
            if self.web_collector is not None:
                self.web_collector._parse_log_line(s)
            if any(tok in s_l for tok in ("acme: error", "failed to obtain certificate", "tls handshake error", "certificate verify failed")):
                ip = _extract_ip_from_text(s)
                self._record(("proxy_tls", svc_l, ip or "local"), "vpn", "proxy_tls_error", ip, service, f"Ошибки TLS/ACME прокси ({service})", s, threshold=3, severity="medium", tactic="Reconnaissance", technique="T1595")

    def _tail_xray_files(self):
        handles = {}
        while not STOP_EVENT.is_set():
            for pattern in self.XRAY_LOG_GLOBS:
                for p in glob.glob(pattern):
                    if p not in handles and os.path.isfile(p):
                        try:
                            fh = open(p, "r", encoding="utf-8", errors="replace")
                            fh.seek(0, os.SEEK_END)
                            handles[p] = (fh, os.stat(p).st_ino)
                        except Exception:
                            pass
            for p in list(handles.keys()):
                fh, ino = handles[p]
                try:
                    for _ in range(200):
                        line = fh.readline()
                        if not line:
                            break
                        self._parse_vpn_line("xray", line)
                    if not os.path.exists(p) or os.stat(p).st_ino != ino:
                        fh.close()
                        handles.pop(p, None)
                except Exception:
                    try:
                        fh.close()
                    except Exception:
                        pass
                    handles.pop(p, None)
            STOP_EVENT.wait(3)

    def run(self):
        threading.Thread(target=self._flush_loop, daemon=True, name="vpn-flush").start()
        threading.Thread(target=self._tail_xray_files, daemon=True, name="xray-files").start()
        active = set()
        while not STOP_EVENT.is_set():
            for cid, name, image in self._discover_containers(self.CONTAINER_RE):
                if cid in active:
                    continue
                active.add(cid)
                threading.Thread(
                    target=self._tail_container,
                    args=(cid, name, image, lambda n, img, ln: self._parse_vpn_line(f"{n} {img}", ln), active),
                    daemon=True, name=f"vpn-{name[:16]}",
                ).start()
            STOP_EVENT.wait(30)


class DockerServiceLogsCollector(threading.Thread, _DockerLogMixin):
    CONTAINER_RE = re.compile(r"(?:stalwart|adguard|rustdesk|hbbs|hbbr|midnight|postgres|mysql|mariadb|redis|mongo|clickhouse)", re.I)

    def __init__(self, writer, cfg, service_collector=None):
        super().__init__(daemon=True, name="docker-svcs")
        self.writer = writer
        self.cfg = cfg
        self.service_collector = service_collector
        self._agg_lock = threading.Lock()
        self._agg = {}

    def _record(self, key, category, event_type, ip, user, proc_name, title, raw, threshold=5, severity="medium", tactic="Credential Access", technique="T1110"):
        ip_n = normalize_ip(ip) if ip else None
        if ip_n and is_ignored_ip(ip_n, self.cfg):
            return
        now = time.time()
        with self._agg_lock:
            b = self._agg.get(key)
            if not b:
                self._agg[key] = {
                    "t": now, "category": category, "event_type": event_type, "ip": ip_n,
                    "users": {user} if user else set(), "proc": proc_name, "title": title,
                    "count": 1, "threshold": threshold, "severity": severity,
                    "tactic": tactic, "technique": technique, "raw": raw,
                }
            else:
                b["count"] += 1
                if user:
                    b["users"].add(user)

    def _flush_buckets(self, force=False):
        now = time.time()
        ready = []
        with self._agg_lock:
            for k in list(self._agg.keys()):
                if force or now - self._agg[k]["t"] >= 18:
                    ready.append(self._agg.pop(k))
        for item in ready:
            if item["count"] < item["threshold"]:
                continue
            users = sorted(item["users"])[:8]
            sev = "high" if (item["severity"] == "high" or item["count"] >= item["threshold"] * 2) else item["severity"]
            self.writer.emit({
                "category": item["category"],
                "event_type": item["event_type"],
                "severity": sev,
                "title": f"{item['title']} ({item['count']}x)",
                "summary": f"IP: {item['ip'] or 'local'}" + (f", пользователи: {', '.join(users)}" if users else ""),
                "src_ip": item["ip"],
                "username": users[0] if users else None,
                "process_name": item["proc"],
                "mitre_tactic": item["tactic"],
                "mitre_technique": item["technique"],
                "count": item["count"],
                "details": {"users": users} if users else {},
                "raw_log": item["raw"][:1500],
            })

    def _flush_loop(self):
        while not STOP_EVENT.is_set():
            STOP_EVENT.wait(20)
            self._flush_buckets()

    def _parse_container_line(self, service, line):
        s = (line or "").strip()
        if not s:
            return
        svc_l = (service or "").lower()
        s_l = s.lower()

        # Stalwart Mail (Docker)
        if "stalwart" in svc_l:
            ip = _extract_ip_from_text(s)
            usr_m = re.search(r'(?:account|user|username|login)[=:\s"\']+([^"\s,;>]+)', s, re.I)
            usr = usr_m.group(1) if usr_m else None
            if any(tok in s_l for tok in ("authentication failed", "invalid credentials", "auth-failed", "auth failed", "login failed")):
                self._record(("stalwart_auth", ip or "local"), "mail", "mail_auth_failed", ip, usr, "stalwart", "Перебор аутентификации Stalwart Mail", s, threshold=5, severity="high")
                return
            if "relay access denied" in s_l or "554 5.7.1" in s_l or "relaying denied" in s_l:
                self._record(("stalwart_relay", ip or "local"), "mail", "mail_relay_denied", ip, usr, "stalwart", "Попытки несанкционированного релея Stalwart Mail", s, threshold=5, severity="medium", tactic="Initial Access", technique="T1190")
                return

        # AdGuard Home (Docker)
        if "adguard" in svc_l:
            ip = _extract_ip_from_text(s)
            if any(tok in s_l for tok in ("wrong password", "authentication failed", "invalid credentials")) or ("/control/login" in s_l and ("401" in s_l or "403" in s_l)):
                self._record(("adguard_auth", ip or "local"), "dns", "dns_admin_auth_failed", ip, None, "adguard", "Перебор входа в веб-интерфейс AdGuard Home", s, threshold=3, severity="high")
                return
            if any(tok in s_l for tok in ("rate limit", "ratelimit", "exceeded", "refused")):
                if ip:
                    self._record(("adguard_flood", ip), "dns", "dns_blocked_burst", ip, None, "adguard", "Всплеск DNS-ограничений AdGuard Home", s, threshold=10, severity="medium", tactic="Impact", technique="T1498")
                return

        # RustDesk (hbbs / hbbr / rustdesk)
        if any(tok in svc_l for tok in ("rustdesk", "hbbs", "hbbr")):
            if any(tok in s_l for tok in ("invalid key", "unauthorized", "wrong password", "verification failed", "banned", "key mismatch")):
                ip = _extract_ip_from_text(s)
                self._record(("rustdesk_auth", ip or "local"), "vpn", "rustdesk_auth_failed", ip, None, "rustdesk", "Ошибки ключа/доступа RustDesk", s, threshold=5, severity="high")
                return

        # Midnight Protocol (Docker)
        if "midnight" in svc_l:
            if any(tok in s_l for tok in ("invalid token", "unauthorized", "forbidden", "too many requests", " 401 ", " 403 ", " 429 ")):
                ip = _extract_ip_from_text(s)
                self._record(("midnight_auth", ip or "local"), "web", "midnight_auth_failed", ip, None, "midnight-protocol", "Ошибки доступа к Midnight Protocol", s, threshold=5, severity="high")
                return

        # Docker БД (PostgreSQL / MySQL / MariaDB / Redis / MongoDB / ClickHouse)
        if self.service_collector is not None and any(tok in svc_l for tok in ("postgres", "mysql", "mariadb", "redis", "mongo", "clickhouse")):
            self.service_collector._parse_service_line(service, s)

    def run(self):
        threading.Thread(target=self._flush_loop, daemon=True, name="dsvc-flush").start()
        active = set()
        while not STOP_EVENT.is_set():
            for cid, name, image in self._discover_containers(self.CONTAINER_RE):
                if cid in active:
                    continue
                active.add(cid)
                threading.Thread(
                    target=self._tail_container,
                    args=(cid, name, image, lambda n, img, ln: self._parse_container_line(f"{n} {img}", ln), active),
                    daemon=True, name=f"dsvc-{name[:16]}",
                ).start()
            STOP_EVENT.wait(30)


class DriftCollector(threading.Thread):
    """Отслеживает дрейф критичных списков: SSH authorized_keys, пользователи с shell/UID 0, systemd-юниты, cron."""

    def __init__(self, writer, cfg):
        super().__init__(daemon=True, name="drift")
        self.writer = writer
        self.cfg = cfg
        self.state_path = os.path.join(BASE_DIR, "drift_baseline.json")

    def _collect_ssh_keys(self):
        keys = {}
        paths = ["/root/.ssh/authorized_keys"]
        try:
            if os.path.isdir("/home"):
                for name in os.listdir("/home"):
                    paths.append(os.path.join("/home", name, ".ssh", "authorized_keys"))
        except Exception:
            pass
        for p in paths:
            if not os.path.isfile(p):
                continue
            try:
                with open(p, "r", encoding="utf-8", errors="ignore") as f:
                    for ln in f:
                        s = ln.strip()
                        if not s or s.startswith("#"):
                            continue
                        parts = s.split()
                        if len(parts) >= 2:
                            digest = hashlib.sha256(parts[1].encode("utf-8", errors="ignore")).hexdigest()[:16]
                            comment = parts[2][:64] if len(parts) >= 3 else ""
                            keys[f"{p}:{digest}"] = f"{parts[0]} {comment}".strip()
            except Exception:
                pass
        return keys

    def _collect_users(self):
        users = {}
        nologin = ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false", "/bin/sync")
        try:
            with open("/etc/passwd", "r", encoding="utf-8", errors="ignore") as f:
                for ln in f:
                    parts = ln.strip().split(":")
                    if len(parts) < 7:
                        continue
                    uname, _, uid_s, _, _, home, shell = parts[:7]
                    try:
                        uid = int(uid_s)
                    except ValueError:
                        continue
                    if uid == 0 or (shell and shell not in nologin):
                        users[uname] = f"uid={uid} shell={shell} home={home}"
        except Exception:
            pass
        return users

    def _collect_systemd(self):
        units = {}
        base = "/etc/systemd/system"
        try:
            if os.path.isdir(base):
                for name in sorted(os.listdir(base)):
                    if not (name.endswith(".service") or name.endswith(".timer")):
                        continue
                    p = os.path.join(base, name)
                    if os.path.isfile(p):
                        try:
                            st = os.stat(p)
                            units[name] = f"size={st.st_size}"
                        except Exception:
                            units[name] = "present"
        except Exception:
            pass
        return units

    def _collect_cron(self):
        jobs = {}
        sources = ["/etc/crontab"]
        for d in ("/etc/cron.d", "/var/spool/cron/crontabs", "/var/spool/cron"):
            if os.path.isdir(d):
                try:
                    for name in sorted(os.listdir(d)):
                        p = os.path.join(d, name)
                        if os.path.isfile(p):
                            sources.append(p)
                except Exception:
                    pass
        for p in sources:
            if not os.path.isfile(p):
                continue
            try:
                with open(p, "r", encoding="utf-8", errors="ignore") as f:
                    for ln in f:
                        s = ln.strip()
                        if not s or s.startswith("#"):
                            continue
                        digest = hashlib.sha256(s.encode("utf-8", errors="ignore")).hexdigest()[:16]
                        jobs[f"{p}:{digest}"] = s[:180]
            except Exception:
                pass
        return jobs

    def _snapshot(self):
        return {
            "ssh_keys": self._collect_ssh_keys(),
            "users": self._collect_users(),
            "systemd": self._collect_systemd(),
            "cron": self._collect_cron(),
        }

    def _load_baseline(self):
        try:
            with open(self.state_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict):
                    return data
        except Exception:
            pass
        return None

    def _save_baseline(self, snap):
        try:
            tmp = self.state_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(snap, f, ensure_ascii=False)
            os.replace(tmp, self.state_path)
        except Exception:
            pass

    def _diff_and_emit(self, prev, cur):
        specs = [
            ("ssh_keys", "ssh", "drift_ssh_key", "high", "Изменение SSH authorized_keys", "Persistence", "T1098.004"),
            ("users", "auth", "drift_user_account", "high", "Изменение привилегированных/shell-пользователей", "Persistence", "T1136.001"),
            ("systemd", "systemd", "drift_systemd_unit", "medium", "Изменение системных юнитов systemd", "Persistence", "T1543.002"),
            ("cron", "ssh", "drift_cron_job", "medium", "Изменение задач cron", "Persistence", "T1053.003"),
        ]
        for key, cat, ev_type, sev, title, tactic, tech in specs:
            old_map = prev.get(key) if isinstance(prev.get(key), dict) else {}
            new_map = cur.get(key) if isinstance(cur.get(key), dict) else {}
            added = [f"{k} ({new_map[k]})" for k in new_map if k not in old_map]
            removed = [f"{k} ({old_map[k]})" for k in old_map if k not in new_map]
            if not added and not removed:
                continue
            parts = []
            if added:
                parts.append(f"добавлено: {len(added)}")
            if removed:
                parts.append(f"удалено: {len(removed)}")
            self.writer.emit({
                "category": cat,
                "event_type": ev_type,
                "severity": sev if added else "low",
                "title": f"{title} ({', '.join(parts)})",
                "summary": "; ".join((added[:3] + [f"-{x}" for x in removed[:2]]))[:300],
                "mitre_tactic": tactic,
                "mitre_technique": tech,
                "details": {"drift_kind": key, "added": added[:20], "removed": removed[:20]},
                "raw_log": json.dumps({"added": added[:10], "removed": removed[:10]}, ensure_ascii=False)[:1500],
            })

    def run(self):
        prev = self._load_baseline()
        if prev is None:
            prev = self._snapshot()
            self._save_baseline(prev)
        while not STOP_EVENT.is_set():
            STOP_EVENT.wait(60)
            if STOP_EVENT.is_set():
                break
            try:
                cur = self._snapshot()
                self._diff_and_emit(prev, cur)
                if cur != prev:
                    self._save_baseline(cur)
                prev = cur
            except Exception:
                pass


def handle_sig(signum, frame):
    STOP_EVENT.set()


def main():
    os.makedirs(BASE_DIR, exist_ok=True)
    signal.signal(signal.SIGTERM, handle_sig)
    signal.signal(signal.SIGINT, handle_sig)
    cfg = load_config()
    mods = cfg.get("modules", {})
    writer = EventWriter()

    threads = []
    web_collector = WebWordPressCollector(writer, cfg) if mods.get("web", True) else None
    svc_collector = ServiceAuthCollector(writer, cfg) if mods.get("services", True) else None
    if mods.get("ssh", True):
        threads.append(SshAuthCollector(writer, cfg))
    if mods.get("auditd", True):
        threads.append(AuditExecCollector(writer, cfg))
    if mods.get("network", True):
        threads.append(NetworkCollector(writer, cfg))
    if mods.get("fim", True):
        threads.append(FimCollector(writer, cfg))
    if mods.get("docker", True):
        threads.append(DockerCollector(writer, cfg))
    if mods.get("systemd", True):
        threads.append(SystemdCollector(writer, cfg))
    if web_collector is not None:
        threads.append(web_collector)
    if svc_collector is not None:
        threads.append(svc_collector)
    if mods.get("vpn", True):
        threads.append(VpnProxyCollector(writer, cfg, web_collector=web_collector))
    if mods.get("docker_logs", True):
        threads.append(DockerServiceLogsCollector(writer, cfg, service_collector=svc_collector))
    if mods.get("fim", True) or mods.get("ssh", True):
        threads.append(DriftCollector(writer, cfg))

    for t in threads:
        t.start()

    writer.emit({
        "category": "systemd",
        "event_type": "agent_started",
        "severity": "info",
        "title": "Агент Сирена запущен",
        "summary": f"Хост: {socket.gethostname()}, активные модули: {', '.join(k for k, v in mods.items() if v)}",
        "process_name": "dementia-sirena",
    })

    while not STOP_EVENT.is_set():
        STOP_EVENT.wait(5)
    writer.flush_state()


if __name__ == "__main__":
    main()
`;

// Inspect only the chains managed by Sirena. A failed read must never confirm removal.
const FIREWALL_SCRIPT = String.raw`
import ipaddress, json, os, re, subprocess

def run(*args):
    return subprocess.check_output(args, universal_newlines=True, timeout=15)

def entries(backend):
    if backend == 'nftables':
        rules = run('nft', '-n', '-a', 'list', 'chain', 'inet', 'sirena', 'input')
        for line in rules.splitlines():
            match = re.fullmatch(r'\s*ip6? saddr (\S+) drop\s+# handle (\d+)\s*', line)
            if not match and ' saddr ' in line and ' drop' in line:
                raise ValueError('Unrecognized nftables rule')
            if match:
                yield str(ipaddress.ip_address(match[1])), ['nft', 'delete', 'rule', 'inet', 'sirena', 'input', 'handle', match[2]]
    else:
        for line in run(backend, '-S', 'SIRENA_BLOCK').splitlines():
            match = re.fullmatch(r'-A SIRENA_BLOCK -s (\S+) -j DROP', line)
            if not match and line.startswith('-A ') and ' -j DROP' in line:
                raise ValueError('Unrecognized iptables rule')
            if match:
                net = ipaddress.ip_network(match[1])
                if net.num_addresses == 1:
                    yield str(net.network_address), [backend, '-D', 'SIRENA_BLOCK', '-s', match[1], '-j', 'DROP']

if os.environ['SIRENA_MODE'] == 'unblock':
    raw = os.environ['SIRENA_TARGET_IP']
    target = ipaddress.ip_address(raw)
    backend = os.environ['SIRENA_BACKEND']
    if backend == 'iptables' and target.version == 6:
        backend = 'ip6tables'
    if backend not in ('nftables', 'iptables', 'ip6tables'):
        raise ValueError('Unknown firewall')
    for address, command in list(entries(backend)):
        if address == str(target):
            run(*command)
    if any(address == str(target) for address, _ in entries(backend)):
        raise RuntimeError('Rule still present')
    print('UNBLOCKED:' + raw)
else:
    reader = None
    try:
        import geoip2.database
        reader = geoip2.database.Reader('/usr/share/GeoIP/GeoLite2-Country.mmdb')
    except Exception:
        pass
    inventory = {}
    for backend in ('nftables', 'iptables', 'ip6tables'):
        try:
            addresses = dict.fromkeys(address for address, _ in entries(backend))
        except (OSError, ValueError, subprocess.SubprocessError):
            continue
        if reader:
            for address in addresses:
                try:
                    addresses[address] = reader.country(address).country.iso_code
                except Exception:
                    pass
        inventory[backend] = addresses
    print(json.dumps({'chains': inventory, 'geo': bool(reader)}))
`;

// Lookup stays on the node that recorded the source. Missing databases are optional.
const SOURCE_LOOKUP = String.raw`
def source_profiles(events):
    try:
        import geoip2.database
    except Exception:
        return {}
    ips = set(os.environ.get("SIRENA_LOOKUP", "").split())
    ips.update(e["src_ip"] for e in events if isinstance(e.get("src_ip"), str))
    found = {}
    if not ips:
        return {}
    for kind in ("Country", "ASN"):
        try:
            with geoip2.database.Reader("/usr/share/GeoIP/GeoLite2-" + kind + ".mmdb") as reader:
                for ip in ips:
                    try:
                        if kind == "Country":
                            code = reader.country(ip).country.iso_code
                            if code:
                                found.setdefault(ip, {})["country"] = code
                        else:
                            record = reader.asn(ip)
                            found.setdefault(ip, {}).update(asn=record.autonomous_system_number,
                                provider=(record.autonomous_system_organization or "")[:120])
                    except Exception:
                        continue
        except Exception:
            continue
    return found
`;

// Configuration snapshots stay on the node. Exclude runtime counters and dynamic block lists.
const AUDIT_FINGERPRINTS = String.raw`
import hashlib
def fingerprint(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()

def firewall_snapshot():
    if shutil.which("nft"):
        raw = subprocess.check_output(["nft", "-s", "-n", "list", "ruleset"], text=True,
                                      stderr=subprocess.DEVNULL, timeout=5)
        rules = re.split(r"(?m)(?=^table )", raw)
        return fingerprint("nft\n" + "".join(part for part in rules
            if not re.match(r"^table \S+ (sirena|f2b-table)\s", part)))
    tables = []
    for command in ("iptables-save", "ip6tables-save"):
        if shutil.which(command):
            raw = subprocess.check_output([command], text=True, stderr=subprocess.DEVNULL, timeout=5)
            tables.append(command)
            for line in raw.splitlines():
                if line.startswith(("#", "-A SIRENA_BLOCK ", "-A f2b-")):
                    continue
                tables.append(re.sub(r"\[\d+:\d+\]", "[0:0]", line))
    return fingerprint("\n".join(tables)) if tables else None

snapshots = {}
for key,path in [('collector','/opt/dementia-sirena/config.json'),('unit','/etc/systemd/system/velafall-sirena.service')]:
    try:
        fd = os.open(path,os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as stream:
            info = os.fstat(fd)
            if stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_size < 1024*1024:
                snapshots[key] = hashlib.sha256(stream.read(1024*1024)).hexdigest()
    except OSError:
        pass
try:
    with open('/etc/passwd', encoding='utf-8') as accounts:
        snapshots['users'] = sorted({line.split(':', 1)[0] for line in accounts if line.count(':') >= 6})
except Exception:
    pass
if sshd_t.strip():
    snapshots["ssh"] = fingerprint(ssh_source + "\n" + sshd_t)
try:
    snapshots["firewall"] = firewall_snapshot()
except Exception:
    pass
`;

const PERMISSIONS = String.raw`
import os, stat
def collector_permissions(repair=False):
    root = os.open('/opt', os.O_DIRECTORY | os.O_NOFOLLOW)
    handles = []
    try:
        stat_root = os.fstat(root)
        if stat_root.st_uid or stat_root.st_mode & 0o022:
            raise ValueError('untrusted parent')
        directory = os.open('dementia-sirena', os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root)
        handles.append((directory,0o700))
        if os.fstat(directory).st_uid:
            raise ValueError('invalid owner')
        for name,mode in [('config.json',0o600),('agent.py',0o700),('meta.env',0o600),('events.jsonl',0o600)]:
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
            except FileNotFoundError:
                if name == 'events.jsonl':
                    continue
                raise
            handles.append((fd,mode))
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != 0:
                raise ValueError('invalid collector file')
        if repair:
            for fd,mode in handles:
                os.fchmod(fd,mode)
        return all(stat.S_IMODE(os.fstat(fd).st_mode)==mode for fd,mode in handles)
    finally:
        for fd,_ in handles:
            os.close(fd)
        os.close(root)
`;

const LINUX_CHECKS = String.raw`
import hashlib
def unit_active(name):
    try:
        return subprocess.run(['systemctl','is-active','--quiet',name],timeout=4,stderr=subprocess.DEVNULL).returncode == 0
    except (OSError,subprocess.TimeoutExpired):
        return False
if os.path.lexists('/opt/dementia-sirena'):
    try:
        correct = collector_permissions()
    except (OSError,ValueError):
        correct = False
    add('sirena_permissions','Доступ к данным Сирены','pass' if correct else 'fail',10,
        'Только root' if correct else 'Проверьте владельца, тип и режим файлов','Ограничьте права в меню обслуживания коллектора.')
    intact = False
    try:
        fd = os.open('/opt/dementia-sirena/agent.py',os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW)
        with os.fdopen(fd,'rb') as stream:
            intact = stat.S_ISREG(os.fstat(fd).st_mode) and os.fstat(fd).st_size < 1024*1024 and hashlib.sha256(stream.read(1024*1024)).hexdigest() == '${createHash('sha256').update(AGENT_SCRIPT).digest('hex')}'
    except OSError:
        pass
    add('sirena_integrity','Целостность коллектора','pass' if intact else 'fail',15,
        'SHA-256 совпадает' if intact else 'Версия отличается или файл недоступен','Проверьте версию и историю изменений перед переустановкой.')
    active = unit_active(os.environ.get('SIRENA_SERVICE','velafall-sirena'))
    add('sirena_service','Служба Сирены','pass' if active else 'fail',10,
        'Активна' if active else 'Не удалось подтвердить запуск','Проверьте журнал коллектора.')
active = unit_active('auditd')
add('auditd_service','Системный аудит auditd','pass' if active else 'warn',5,
    'Активен' if active else 'Не подтверждён','Проверьте состояние службы и правила аудита.')
try:
    with open('/etc/passwd') as source:
        roots = [row for row in source if row.split(':')[2]=='0']
    root_ok = len(roots)==1 and roots[0].startswith('root:')
    add('privileged_accounts','Учётные записи с UID 0','pass' if root_ok else 'fail',10,
        'Только root' if root_ok else 'Нет единственной записи root с UID 0','Проверьте локальные привилегированные учётные записи.')
except (OSError,IndexError):
    add('privileged_accounts','Учётные записи с UID 0','warn',10,'Нет данных')
for key,title in [('protected_hardlinks','Защита жёстких ссылок'),('protected_symlinks','Защита символических ссылок')]:
    try:
        with open('/proc/sys/fs/'+key) as source:
            enabled = source.read().strip() == '1'
        add(key,title,'pass' if enabled else 'warn',3,'Включена' if enabled else 'Выключена','Проверьте fs.'+key+' в настройках ядра.')
    except OSError:
        add(key,title,'warn',3,'Параметр недоступен')
`;

const DEPLOY_SCRIPT = [
  '#!/bin/bash',
  'set -euo pipefail',
  'umask 077',
  '',
  'MODE="${SIRENA_MODE:-}"',
  'BASE_DIR=/opt/dementia-sirena',
  'AGENT_FILE="$BASE_DIR/agent.py"',
  'CONFIG_FILE="$BASE_DIR/config.json"',
  'EVENTS_FILE="$BASE_DIR/events.jsonl"',
  'META_FILE="$BASE_DIR/meta.env"',
  'UNIT_FILE=/etc/systemd/system/velafall-sirena.service',
  'OLD_UNIT=/etc/systemd/system/dementia-sirena.service',
  'SERVICE=velafall-sirena',
  'if [ ! -f "$UNIT_FILE" ] && [ -f "$OLD_UNIT" ]; then SERVICE=dementia-sirena; fi',
  'export SIRENA_SERVICE="$SERVICE"',
  'AUDIT_RULES=/etc/audit/rules.d/99-dementia-sirena.rules',
  'STATUS_START=---DEMENTIA_SIRENA_STATUS---',
  'STATUS_END=---END_DEMENTIA_SIRENA_STATUS---',
  'PULL_START=---DEMENTIA_SIRENA_PULL---',
  'PULL_END=---END_DEMENTIA_SIRENA_PULL---',
  'LOGS_START=---DEMENTIA_SIRENA_LOGS---',
  'LOGS_END=---END_DEMENTIA_SIRENA_LOGS---',
  'PORTS_START=---DEMENTIA_SIRENA_PORTS---',
  'PORTS_END=---END_DEMENTIA_SIRENA_PORTS---',
  'FAIL2BAN_START=---DEMENTIA_SIRENA_FAIL2BAN---',
  'FAIL2BAN_END=---END_DEMENTIA_SIRENA_FAIL2BAN---',
  'TRIAGE_START=---DEMENTIA_SIRENA_TRIAGE---',
  'TRIAGE_END=---END_DEMENTIA_SIRENA_TRIAGE---',
  'HYGIENE_START=---DEMENTIA_SIRENA_HYGIENE---',
  'HYGIENE_END=---END_DEMENTIA_SIRENA_HYGIENE---',
  '',
  'if [ "$EUID" -ne 0 ]; then',
  '  echo "Ошибка: скрипт Сирены должен выполняться с правами root (sudo)." >&2',
  '  exit 1',
  'fi',
  '',
  'case "$MODE" in',
  '  install|configure|status|pull|block|unblock|inventory|kill-pid|kill-ssh|logs|remove|ports|fail2ban-status|fail2ban-install|fail2ban-unban|fail2ban-remove|triage|hygiene|protect) ;;',
  '  *) echo "Ошибка: неизвестная операция Сирены: $MODE" >&2; exit 1 ;;',
  'esac',
  '',
  'detect_fw_backend() {',
  '  if command -v nft >/dev/null 2>&1; then',
  '    printf "nftables"',
  '  elif command -v iptables >/dev/null 2>&1; then',
  '    printf "iptables"',
  '  else',
  '    printf "none"',
  '  fi',
  '}',
  '',
  'init_firewall() {',
  '  local fw',
  '  fw="$(detect_fw_backend)"',
  '  if [ "$fw" = "nftables" ]; then',
  '    nft list table inet sirena >/dev/null 2>&1 || nft add table inet sirena',
  '    nft list chain inet sirena input >/dev/null 2>&1 || nft add chain inet sirena input "{ type filter hook input priority -10; policy accept; }"',
  '  elif [ "$fw" = "iptables" ]; then',
  '    iptables -N SIRENA_BLOCK 2>/dev/null || true',
  '    iptables -C INPUT -j SIRENA_BLOCK 2>/dev/null || iptables -I INPUT 1 -j SIRENA_BLOCK',
  '    if command -v ip6tables >/dev/null 2>&1; then',
  '      ip6tables -N SIRENA_BLOCK 2>/dev/null || true',
  '      ip6tables -C INPUT -j SIRENA_BLOCK 2>/dev/null || ip6tables -I INPUT 1 -j SIRENA_BLOCK',
  '    fi',
  '  fi',
  '}',
  '',
  'setup_auditd() {',
  '  if [ "${SIRENA_MOD_AUDITD:-1}" != "1" ]; then',
  '    printf "disabled"',
  '    return 0',
  '  fi',
  '  if ! command -v auditctl >/dev/null 2>&1; then',
  '    if command -v apt-get >/dev/null 2>&1; then',
  '      DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 || true',
  '      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq auditd >/dev/null 2>&1 || true',
  '    elif command -v dnf >/dev/null 2>&1; then',
  '      dnf install -y -q audit >/dev/null 2>&1 || true',
  '    elif command -v yum >/dev/null 2>&1; then',
  '      yum install -y -q audit >/dev/null 2>&1 || true',
  '    fi',
  '  fi',
  '  if ! command -v auditctl >/dev/null 2>&1; then',
  '    printf "fallback"',
  '    return 0',
  '  fi',
  '  mkdir -p /etc/audit/rules.d',
  '  cat > "$AUDIT_RULES" <<\'RULES\'',
  '-a always,exit -F arch=b64 -S execve -k sirena_exec',
  '-a always,exit -F arch=b32 -S execve -k sirena_exec',
  '-w /etc/passwd -p wa -k sirena_auth',
  '-w /etc/shadow -p wa -k sirena_auth',
  '-w /etc/sudoers -p wa -k sirena_auth',
  '-w /etc/ssh/sshd_config -p wa -k sirena_auth',
  '-w /etc/crontab -p wa -k sirena_cron',
  '-w /etc/cron.d -p wa -k sirena_cron',
  '-w /etc/systemd/system -p wa -k sirena_systemd',
  '-a always,exit -F arch=b64 -S init_module,finit_module -k sirena_mod',
  'RULES',
  '  chmod 640 "$AUDIT_RULES"',
  '  if systemctl enable --now auditd >/dev/null 2>&1 && (augenrules --load >/dev/null 2>&1 || auditctl -R "$AUDIT_RULES" >/dev/null 2>&1) && auditctl -s >/dev/null 2>&1; then',
  '    printf "active"',
  '  else',
  '    rm -f "$AUDIT_RULES"',
  '    printf "fallback"',
  '  fi',
  '}',
  '',
  'read_meta() {',
  '  local key="$1" fallback="$2" val=""',
  '  if [ -f "$META_FILE" ]; then',
  '    val="$(sed -n "s/^${key}=//p" "$META_FILE" 2>/dev/null | head -n 1 || true)"',
  '  fi',
  '  if [ -n "$val" ]; then printf "%s" "$val"; else printf "%s" "$fallback"; fi',
  '}',
  '',
  'print_status() {',
  '  local running="false" auditd_mode fw_backend ver events_cnt',
  '  if systemctl is-active --quiet "$SERVICE" 2>/dev/null; then running="true"; fi',
  '  auditd_mode="$(read_meta auditd_mode unknown)"',
  '  fw_backend="$(detect_fw_backend)"',
  '  ver="$(read_meta agent_version 1.0.0)"',
  '  events_cnt=0',
  '  if [ -f "$EVENTS_FILE" ]; then events_cnt="$(wc -l < "$EVENTS_FILE" 2>/dev/null | tr -d "[:space:]" || echo 0)"; fi',
  '  [ -n "$events_cnt" ] || events_cnt=0',
  '  printf "%s\n" "$STATUS_START"',
  `  printf '{"running":%s,"auditd_mode":"%s","firewall_backend":"%s","agent_version":"%s","events_buffered":%s}\\n' "$running" "$auditd_mode" "$fw_backend" "$ver" "$events_cnt"`,
  '  printf "%s\n" "$STATUS_END"',
  '}',
  '',
  'if [ "$MODE" = "configure" ]; then',
  '  python3 - "$CONFIG_FILE" <<\'PY\'',
  'import base64, json, os, sys',
  'path = sys.argv[1]',
  'pf = os.environ.get("SIRENA_PAYLOAD_FILE", "")',
  'raw = open(pf, encoding="utf-8").read().strip() if pf else os.environ.get("SIRENA_PAYLOAD_B64", "").strip()',
  'config = json.loads(base64.b64decode(raw))["config"]',
  'with open(path, encoding="utf-8") as fh:',
  '    current = json.load(fh)',
  'if current != config:',
  '    with open(path + ".tmp", "w", encoding="utf-8") as fh:',
  '        json.dump(config, fh, ensure_ascii=False, indent=2)',
  '    open(path + ".pending", "a").close()',
  '    os.replace(path + ".tmp", path)',
  'PY',
  '  if [ -f "$CONFIG_FILE.pending" ]; then',
  '    systemctl restart "$SERVICE"',
  '    systemctl is-active --quiet "$SERVICE"',
  '    rm -f "$CONFIG_FILE.pending"',
  '  fi',
  '  print_status',
  '  exit 0',
  'fi',
  '',
  'if [ "$MODE" = "install" ]; then',
  '  if ! command -v python3 >/dev/null 2>&1; then',
  '    if command -v apt-get >/dev/null 2>&1; then',
  '      DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 || true',
  '      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 >/dev/null 2>&1',
  '    elif command -v dnf >/dev/null 2>&1; then',
  '      dnf install -y -q python3 >/dev/null 2>&1',
  '    elif command -v yum >/dev/null 2>&1; then',
  '      yum install -y -q python3 >/dev/null 2>&1',
  '    else',
  '      echo "Ошибка: python3 не найден и пакетный менеджер не поддерживается." >&2',
  '      exit 1',
  '    fi',
  '  fi',
  '  mkdir -p "$BASE_DIR"',
  '  chmod 700 "$BASE_DIR"',
  '  python3 - "$AGENT_FILE" "$CONFIG_FILE" <<\'PY\'',
  'import base64, json, os, sys',
  'pf = os.environ.get("SIRENA_PAYLOAD_FILE", "")',
  'raw = open(pf, encoding="utf-8").read().strip() if pf else os.environ.get("SIRENA_PAYLOAD_B64", "").strip()',
  'if not raw:',
  '    sys.stderr.write("Ошибка: не передан payload агента Сирены.\\n")',
  '    sys.exit(1)',
  'data = json.loads(base64.b64decode(raw).decode("utf-8"))',
  'with open(sys.argv[1], "w", encoding="utf-8") as fh:',
  '    fh.write(data["agent"])',
  'with open(sys.argv[2], "w", encoding="utf-8") as fh:',
  '    json.dump(data["config"], fh, ensure_ascii=False, indent=2)',
  'PY',
  '  chmod 700 "$AGENT_FILE"',
  '  chmod 600 "$CONFIG_FILE"',
  '  AUDIT_MODE="$(setup_auditd)"',
  '  init_firewall',
  '  cat > "$META_FILE" <<META',
  `agent_version=${AGENT_VERSION}`,
  'auditd_mode=$AUDIT_MODE',
  'installed_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)',
  'META',
  '  chmod 600 "$META_FILE"',
  '  cat > "$UNIT_FILE" <<\'UNIT\'',
  '[Unit]',
  'Description=Velafall Panel Sirena SIEM Agent',
  'After=network-online.target',
  'Wants=network-online.target',
  '',
  '[Service]',
  'Type=simple',
  'ExecStart=/usr/bin/python3 /opt/dementia-sirena/agent.py',
  'Restart=always',
  'RestartSec=3',
  'Nice=10',
  'MemoryMax=96M',
  'CPUQuota=15%',
  '',
  '[Install]',
  'WantedBy=multi-user.target',
  'UNIT',
  '  chmod 644 "$UNIT_FILE"',
  '  systemctl daemon-reload',
  '  systemctl enable velafall-sirena',
  '  if [ -f "$OLD_UNIT" ]; then',
  '    systemctl disable --now dementia-sirena',
  '    rm -f "$OLD_UNIT"',
  '    systemctl daemon-reload',
  '  fi',
  '  SERVICE=velafall-sirena',
  '  export SIRENA_SERVICE="$SERVICE"',
  '  systemctl restart "$SERVICE"',
  '  sleep 1',
  '  print_status',
  '  exit 0',
  'fi',
  '',
  'if [ "$MODE" = "status" ]; then',
  '  print_status',
  '  exit 0',
  'fi',
  '',
  'if [ "$MODE" = "pull" ]; then',
  '  CURSOR="${SIRENA_CURSOR:-0}"',
  '  LIMIT="${SIRENA_LIMIT:-500}"',
  '  printf "%s\n" "$PULL_START"',
  '  python3 - "$CURSOR" "$LIMIT" "$EVENTS_FILE" "$META_FILE" <<\'PY\'',
  'import json, os, subprocess, sys',
  'cursor = int(sys.argv[1]) if sys.argv[1].isdigit() else 0',
  'limit = min(max(int(sys.argv[2]) if sys.argv[2].isdigit() else 500, 1), 2000)',
  'ev_path = sys.argv[3]',
  'meta_path = sys.argv[4]',
  'events = []',
  'max_id = cursor',
  'partial = False',
  'budget = 1536 * 1024 if os.environ.get("SIRENA_WSS") == "1" else None',
  'for p in (ev_path + ".1", ev_path):',
  '    if not os.path.exists(p):',
  '        continue',
  '    with open(p, "r", encoding="utf-8", errors="replace") as fh:',
  '        for line in fh:',
  '            line = line.strip()',
  '            if not line:',
  '                continue',
  '            try:',
  '                rec = json.loads(line)',
  '            except Exception:',
  '                continue',
  '            rid = int(rec.get("id", 0))',
  '            if rid > cursor:',
  '                if budget is not None:',
  '                    budget -= len(json.dumps(rec, ensure_ascii=False).encode("utf-8")) + 2',
  '                    if budget < 0 and events:',
  '                        partial = True',
  '                        break',
  '                events.append(rec)',
  '                if rid > max_id:',
  '                    max_id = rid',
  '                if len(events) >= limit:',
  '                    break',
  '    if partial or len(events) >= limit:',
  '        break',
  'running = subprocess.run(["systemctl", "is-active", "--quiet", __import__("os").environ["SIRENA_SERVICE"]]).returncode == 0',
  'auditd_mode = "unknown"',
  'if os.path.exists(meta_path):',
  '    for ln in open(meta_path, "r", encoding="utf-8", errors="replace"):',
  '        if ln.startswith("auditd_mode="):',
  '            auditd_mode = ln.split("=", 1)[1].strip()',
  SOURCE_LOOKUP,
  'print(json.dumps({"profiles": source_profiles(events), "partial": partial, "cursor": max_id, "events": events, "running": running, "auditd_mode": auditd_mode}, ensure_ascii=False))',
  'PY',
  '  printf "%s\n" "$PULL_END"',
  '  exit 0',
  'fi',
  '',
  'block_one() {',
  '  local IP="$1"',
  '  if [ -z "$IP" ]; then echo "Ошибка: не указан IP." >&2; exit 1; fi',
  '  if command -v ip >/dev/null 2>&1; then',
  '    if ip -o addr show 2>/dev/null | awk \'{print $4}\' | cut -d/ -f1 | grep -Fxq "$IP"; then',
  '      echo "Ошибка: нельзя заблокировать локальный адрес интерфейса ноды ($IP)." >&2',
  '      exit 1',
  '    fi',
  '    if ip route show default 2>/dev/null | awk \'{for (i=1;i<=NF;i++) if ($i=="via") print $(i+1)}\' | grep -Fxq "$IP" || ip -6 route show default 2>/dev/null | awk \'{for (i=1;i<=NF;i++) if ($i=="via") print $(i+1)}\' | grep -Fxq "$IP"; then',
  '      echo "Ошибка: нельзя заблокировать шлюз по умолчанию ноды ($IP)." >&2',
  '      exit 1',
  '    fi',
  '  fi',
  '  if [ "$FW" = "nftables" ]; then',
  '    local family=ip',
  '    if [[ "$IP" == *:* ]]; then family=ip6; fi',
  '    nft list chain inet sirena input | grep -F "$family saddr $IP drop" >/dev/null || nft add rule inet sirena input "$family" saddr "$IP" drop',
  '    nft list chain inet sirena input | grep -F "$family saddr $IP drop" >/dev/null',
  '  elif [ "$FW" = "iptables" ]; then',
  '    if [[ "$IP" == *:* ]]; then',
  '      ip6tables -C SIRENA_BLOCK -s "$IP" -j DROP 2>/dev/null || ip6tables -A SIRENA_BLOCK -s "$IP" -j DROP',
  '      ip6tables -C SIRENA_BLOCK -s "$IP" -j DROP',
  '    else',
  '      iptables -C SIRENA_BLOCK -s "$IP" -j DROP 2>/dev/null || iptables -A SIRENA_BLOCK -s "$IP" -j DROP',
  '      iptables -C SIRENA_BLOCK -s "$IP" -j DROP',
  '    fi',
  '  else',
  '    echo "Ошибка: на ноде не найден nftables или iptables." >&2',
  '    exit 1',
  '  fi',
  '  echo "BLOCKED:$FW:$IP"',
  '}',
  '',
  'if [ "$MODE" = "block" ]; then',
  '  if [ "${SIRENA_AUTOMATIC:-0}" = "1" ]; then',
  '    command -v ip >/dev/null && ip -o addr show >/dev/null && ip route show default >/dev/null || exit 1',
  '    if [[ "${SIRENA_TARGET_IP:-}" == *:* ]]; then ip -6 route show default >/dev/null || exit 1; fi',
  '  fi',
  '  init_firewall',
  '  FW="$(detect_fw_backend)"',
  '  read -ra targets <<< "${SIRENA_TARGET_IP:-}"',
  '  set +e',
  '  for target in "${targets[@]}"; do',
  '    (set -e; block_one "$target")',
  '  done',
  '  exit 0',
  'fi',
  '',
  'if [ "$MODE" = "unblock" ] || [ "$MODE" = "inventory" ]; then',
  "  python3 - <<'SIRENA_FW'",
  FIREWALL_SCRIPT,
  'SIRENA_FW',
  '  exit 0',
  'fi',
  '',
  'if [ "$MODE" = "kill-pid" ]; then',
  '  TPID="${SIRENA_TARGET_PID:-}"',
  '  if ! [[ "$TPID" =~ ^[0-9]+$ ]] || [ "$TPID" -le 1 ]; then',
  '    echo "Ошибка: некорректный PID." >&2',
  '    exit 1',
  '  fi',
  '  if [ "$TPID" -eq "$$" ] || [ "$TPID" -eq "$PPID" ]; then',
  '    echo "Ошибка: нельзя завершить текущую сессию панели." >&2',
  '    exit 1',
  '  fi',
  '  if ! kill -0 "$TPID" 2>/dev/null; then',
  '    echo "Процесс PID $TPID уже завершён."',
  '    exit 0',
  '  fi',
  '  PCOMM="$(cat "/proc/$TPID/comm" 2>/dev/null | tr -d "\\r\\n" || true)"',
  '  PEXE="$(readlink -f "/proc/$TPID/exe" 2>/dev/null || true)"',
  '  PBASE="$(basename "$PEXE" 2>/dev/null || true)"',
  '  for cname in "$PCOMM" "$PBASE"; do',
  '    case "$cname" in',
  '      systemd|init|sshd|dockerd|containerd|containerd-shim|containerd-shim-runc-v2|runc|systemd-journald|systemd-udevd|systemd-networkd|systemd-resolved|dbus-daemon|dbus-broker|amneziawg-go|xray|caddy|sirena-agent|dementia-sirena|cron|crond|fail2ban-server|nft|iptables)',
  '        echo "Ошибка: процесс $cname (PID $TPID) является защищённым системным сервисом." >&2',
  '        exit 1',
  '        ;;',
  '    esac',
  '  done',
  '  kill -TERM "$TPID" 2>/dev/null || true',
  '  sleep 1',
  '  if kill -0 "$TPID" 2>/dev/null; then',
  '    kill -KILL "$TPID" 2>/dev/null || true',
  '  fi',
  '  echo "KILLED_PID:$TPID:${PCOMM:-unknown}:${PEXE:-unknown}"',
  '  exit 0',
  'fi',
  '',
  'if [ "$MODE" = "kill-ssh" ]; then',
  '  TARGET_IP="${SIRENA_TARGET_IP:-}"',
  '  TARGET_USER="${SIRENA_TARGET_USER:-}"',
  '  KILLED=0',
  '  PROTECTED_PIDS=","',
  '  p="$$"',
  '  while [ -n "$p" ] && [ "$p" -gt 1 ] 2>/dev/null; do',
  '    PROTECTED_PIDS="${PROTECTED_PIDS}${p},"',
  '    p="$(ps -o ppid= -p "$p" 2>/dev/null | tr -d "[:space:]" || echo 1)"',
  '  done',
  '  MASTER_PID="$(cat /run/sshd.pid /var/run/sshd.pid 2>/dev/null | head -n 1 | tr -d "[:space:]" || true)"',
  '  if [ -n "$MASTER_PID" ]; then PROTECTED_PIDS="${PROTECTED_PIDS}${MASTER_PID},"; fi',
  '  if [ -n "$TARGET_IP" ] && command -v ss >/dev/null 2>&1; then',
  '    while IFS= read -r pid; do',
  '      [ -z "$pid" ] && continue',
  '      case "$PROTECTED_PIDS" in *,"$pid",*) continue ;; esac',
  '      kill -TERM "$pid" 2>/dev/null && KILLED=$((KILLED + 1)) || true',
  '    done < <(ss -tnpH 2>/dev/null | awk -v ip="$TARGET_IP" \'index($0, "sshd") { r=$5; sub(/:[0-9]+$/, "", r); gsub(/^\\[|\\]$/, "", r); sub(/^::ffff:/, "", r); if (r == ip) print }\' | sed -n "s/.*pid=\\([0-9]\\+\\).*/\\1/p" | sort -u)',
  '  elif [ -n "$TARGET_USER" ]; then',
  '    while IFS= read -r pid; do',
  '      [ -z "$pid" ] && continue',
  '      case "$PROTECTED_PIDS" in *,"$pid",*) continue ;; esac',
  '      kill -TERM "$pid" 2>/dev/null && KILLED=$((KILLED + 1)) || true',
  '    done < <(pgrep -u "$TARGET_USER" -f "sshd:" 2>/dev/null || true)',
  '  fi',
  '  echo "KILLED_SSH:$KILLED"',
  '  exit 0',
  'fi',
  '',
  'if [ "$MODE" = "logs" ]; then',
  '  LINES="${SIRENA_LOG_LINES:-120}"',
  '  if ! [[ "$LINES" =~ ^[0-9]+$ ]] || [ "$LINES" -lt 10 ] || [ "$LINES" -gt 1000 ]; then LINES=120; fi',
  '  printf "%s\n" "$LOGS_START"',
  '  journalctl -u "$SERVICE" -n "$LINES" --no-pager 2>&1 || true',
  '  printf "%s\n" "$LOGS_END"',
  '  exit 0',
  'fi',
  '',
  'if [ "$MODE" = "ports" ]; then',
  '  printf "%s\\n" "$PORTS_START"',
  '  python3 - <<\'PYPORTS\'',
  'import json, os, re, subprocess',
  'docker_ports = {}',
  'try:',
  '    out = subprocess.check_output(["docker", "ps", "--format", "{{.Names}}\\t{{.Ports}}"], text=True, stderr=subprocess.DEVNULL, timeout=8)',
  '    for ln in out.splitlines():',
  '        if "\\t" not in ln: continue',
  '        cname, pstr = ln.split("\\t", 1)',
  '        for m in re.finditer(r":(\\d+)->\\d+/(tcp|udp)", pstr):',
  '            docker_ports[(m.group(2), int(m.group(1)))] = cname',
  'except Exception:',
  '    pass',
  'items = []',
  'seen = set()',
  'try:',
  '    out = subprocess.check_output(["ss", "-tunlpH"], text=True, stderr=subprocess.DEVNULL, timeout=10)',
  '    for ln in out.splitlines():',
  '        parts = ln.split()',
  '        if len(parts) < 5: continue',
  '        proto = parts[0].lower()',
  '        if proto.startswith("tcp"): proto = "tcp"',
  '        elif proto.startswith("udp"): proto = "udp"',
  '        else: continue',
  '        local = parts[4]',
  '        if "]:" in local:',
  '            addr, port_s = local.rsplit("]:", 1)',
  '            addr = addr.lstrip("[")',
  '        elif ":" in local:',
  '            addr, port_s = local.rsplit(":", 1)',
  '        else:',
  '            continue',
  '        addr = addr.split("%")[0] or "*"',
  '        try:',
  '            port = int(port_s)',
  '        except ValueError:',
  '            continue',
  '        key = (proto, addr, port)',
  '        if key in seen: continue',
  '        seen.add(key)',
  '        rest = " ".join(parts[6:]) if len(parts) > 6 else ""',
  '        pm = re.search(r"\\"([^\\"]+)\\"", rest)',
  '        pidm = re.search(r"pid=(\\d+)", rest)',
  '        proc = pm.group(1) if pm else ""',
  '        pid = int(pidm.group(1)) if pidm else None',
  '        cmdline = ""',
  '        if pid:',
  '            try:',
  '                with open(f"/proc/{pid}/cmdline", "rb") as f:',
  '                    cmdline = f.read().replace(b"\\x00", b" ").decode("utf-8", "ignore").strip()[:260]',
  '            except Exception:',
  '                pass',
  '        ext = addr not in ("127.0.0.1", "::1", "127.0.0.53", "127.0.0.54")',
  '        items.append({',
  '            "protocol": proto,',
  '            "bind_addr": addr,',
  '            "port": port,',
  '            "pid": pid,',
  '            "process_name": proc,',
  '            "cmdline": cmdline,',
  '            "docker_container": docker_ports.get((proto, port), ""),',
  '            "external": ext,',
  '        })',
  'except Exception:',
  '    pass',
  'print(json.dumps({"ports": items}, ensure_ascii=False))',
  'PYPORTS',
  '  printf "%s\\n" "$PORTS_END"',
  '  exit 0',
  'fi',
  '',
  'emit_fail2ban_status() {',
  '  printf "%s\\n" "$FAIL2BAN_START"',
  '  python3 - <<\'PYF2B\'',
  'import json, os, re, shutil, subprocess',
  'installed = bool(shutil.which("fail2ban-client"))',
  'running = False',
  'version = ""',
  'jails = []',
  'config = {}',
  'if installed:',
  '    try:',
  '        version = subprocess.check_output(["fail2ban-client", "--version"], text=True, stderr=subprocess.DEVNULL, timeout=5).splitlines()[0].strip()[:80]',
  '    except Exception:',
  '        pass',
  '    try:',
  '        rc = subprocess.call(["systemctl", "is-active", "--quiet", "fail2ban"])',
  '        running = (rc == 0)',
  '    except Exception:',
  '        pass',
  '    if running:',
  '        try:',
  '            out = subprocess.check_output(["fail2ban-client", "status"], text=True, stderr=subprocess.DEVNULL, timeout=8)',
  '            m = re.search(r"Jail list:\\s*(.*)", out)',
  '            names = [x.strip() for x in (m.group(1).split(",") if m else []) if x.strip()]',
  '            for jname in names[:20]:',
  '                jinfo = {"name": jname, "currently_failed": 0, "total_failed": 0, "currently_banned": 0, "total_banned": 0, "banned_ips": []}',
  '                try:',
  '                    jo = subprocess.check_output(["fail2ban-client", "status", jname], text=True, stderr=subprocess.DEVNULL, timeout=6)',
  '                    for fld, rx in [("currently_failed", r"Currently failed:\\s*(\\d+)"), ("total_failed", r"Total failed:\\s*(\\d+)"), ("currently_banned", r"Currently banned:\\s*(\\d+)"), ("total_banned", r"Total banned:\\s*(\\d+)")]:',
  '                        mm = re.search(rx, jo)',
  '                        if mm: jinfo[fld] = int(mm.group(1))',
  '                    bm = re.search(r"Banned IP list:\\s*(.*)", jo)',
  '                    if bm: jinfo["banned_ips"] = [ip.strip() for ip in bm.group(1).split() if ip.strip()][:200]',
  '                except Exception:',
  '                    pass',
  '                jails.append(jinfo)',
  '        except Exception:',
  '            pass',
  'cfg_path = "/etc/fail2ban/jail.d/dementia-sirena.local"',
  'if os.path.isfile(cfg_path):',
  '    try:',
  '        with open(cfg_path, "r", encoding="utf-8", errors="ignore") as f:',
  '            txt = f.read()',
  '        config["managed"] = True',
  '        for k in ("bantime", "findtime", "maxretry", "banaction", "ignoreip", "bantime.increment"):',
  '            mm = re.search(rf"^{re.escape(k)}\\s*=\\s*(.+)$", txt, re.M)',
  '            if mm: config[k] = mm.group(1).strip()',
  '        for sec, flag in (("sshd", "sshd_enabled"), ("recidive", "recidive_enabled"), ("nginx-http-auth", "nginx_enabled")):',
  '            sm = re.search(rf"^\\[{re.escape(sec)}\\]([\\s\\S]*?)(?=^\\[|\\Z)", txt, re.M)',
  '            if sm:',
  '                em = re.search(r"^enabled\\s*=\\s*(\\S+)", sm.group(1), re.M)',
  '                if em: config[flag] = em.group(1).strip().lower() in ("true", "1", "yes")',
  '    except Exception:',
  '        pass',
  'print(json.dumps({"installed": installed, "running": running, "version": version, "jails": jails, "config": config}, ensure_ascii=False))',
  'PYF2B',
  '  printf "%s\\n" "$FAIL2BAN_END"',
  '}',
  '',
  'if [ "$MODE" = "fail2ban-status" ]; then',
  '  emit_fail2ban_status',
  '  exit 0',
  'fi',
  '',
  'if [ "$MODE" = "fail2ban-install" ]; then',
  '  if ! command -v fail2ban-client >/dev/null 2>&1; then',
  '    if command -v apt-get >/dev/null 2>&1; then',
  '      DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq fail2ban >/dev/null',
  '    elif command -v dnf >/dev/null 2>&1; then',
  '      dnf install -y -q fail2ban >/dev/null',
  '    elif command -v yum >/dev/null 2>&1; then',
  '      yum install -y -q fail2ban >/dev/null',
  '    else',
  '      echo "Ошибка: не найден поддерживаемый пакетный менеджер (apt/dnf/yum) для установки fail2ban." >&2',
  '      exit 1',
  '    fi',
  '  fi',
  '  mkdir -p /etc/fail2ban/jail.d',
  '  python3 - <<\'PYF2BCFG\'',
  'import base64, json, os, shutil',
  'pf = os.environ.get("SIRENA_PAYLOAD_FILE", "")',
  'raw = open(pf, encoding="utf-8").read().strip() if pf else os.environ.get("SIRENA_PAYLOAD_B64", "").strip()',
  'cfg = json.loads(base64.b64decode(raw).decode("utf-8")) if raw else {}',
  'bantime = int(cfg.get("bantime", 3600))',
  'findtime = int(cfg.get("findtime", 600))',
  'maxretry = int(cfg.get("maxretry", 5))',
  'inc = "true" if cfg.get("bantime_increment", True) else "false"',
  'banaction = str(cfg.get("banaction") or ("nftables-multiport" if shutil.which("nft") else "iptables-multiport"))',
  'ignore_ips = ["127.0.0.1/8", "::1"] + [str(x) for x in (cfg.get("ignoreip") or []) if str(x)]',
  'ignore_line = " ".join(dict.fromkeys(ignore_ips))',
  'backend = "systemd" if shutil.which("journalctl") else "auto"',
  'lines = [',
  '    "# Managed by Dementia Sirena",',
  '    "[DEFAULT]",',
  '    f"bantime = {bantime}",',
  '    f"findtime = {findtime}",',
  '    f"maxretry = {maxretry}",',
  '    f"bantime.increment = {inc}",',
  '    f"banaction = {banaction}",',
  '    f"ignoreip = {ignore_line}",',
  '    f"backend = {backend}",',
  '    "",',
  ']',
  'if cfg.get("sshd_enabled", True):',
  '    sshd_port = int(cfg.get("sshd_port", 22))',
  '    lines += ["[sshd]", "enabled = true", f"port = {sshd_port}", f"backend = {backend}", ""]',
  'else:',
  '    lines += ["[sshd]", "enabled = false", ""]',
  'if cfg.get("recidive_enabled", False):',
  '    lines += ["[recidive]", "enabled = true", "bantime = 86400", "findtime = 86400", "maxretry = 3", ""]',
  'if cfg.get("nginx_enabled", False) and os.path.isdir("/var/log/nginx"):',
  '    lines += ["[nginx-http-auth]", "enabled = true", ""]',
  'with open("/etc/fail2ban/jail.d/dementia-sirena.local", "w", encoding="utf-8") as f:',
  '    f.write("\\n".join(lines))',
  'PYF2BCFG',
  '  chmod 640 /etc/fail2ban/jail.d/dementia-sirena.local',
  '  systemctl enable fail2ban >/dev/null 2>&1 || true',
  '  systemctl restart fail2ban',
  '  emit_fail2ban_status',
  '  exit 0',
  'fi',
  '',
  'if [ "$MODE" = "fail2ban-unban" ]; then',
  '  JAIL="${SIRENA_F2B_JAIL:-}"',
  '  IP="${SIRENA_TARGET_IP:-}"',
  '  if [ -z "$JAIL" ] || [ -z "$IP" ]; then echo "Ошибка: не указаны jail или IP." >&2; exit 1; fi',
  '  fail2ban-client set "$JAIL" unbanip "$IP" >/dev/null',
  '  emit_fail2ban_status',
  '  exit 0',
  'fi',
  '',
  'if [ "$MODE" = "fail2ban-remove" ]; then',
  '  rm -f /etc/fail2ban/jail.d/dementia-sirena.local',
  '  if [ "${SIRENA_F2B_STOP:-0}" = "1" ]; then',
  '    systemctl disable --now fail2ban >/dev/null 2>&1 || true',
  '  else',
  '    systemctl reload fail2ban >/dev/null 2>&1 || systemctl restart fail2ban >/dev/null 2>&1 || true',
  '  fi',
  '  emit_fail2ban_status',
  '  exit 0',
  'fi',
  '',
  'if [ "$MODE" = "triage" ]; then',
  '  printf "%s\\n" "$TRIAGE_START"',
  '  python3 - <<\'PYTRIAGE\'',
  'import json, os, subprocess',
  'def run(cmd, limit=4000):',
  '    try:',
  '        return subprocess.check_output(cmd, text=True, stderr=subprocess.STDOUT, timeout=8)[:limit]',
  '    except Exception as e:',
  '        return f"(ошибка сбора: {e})"',
  'tpid = os.environ.get("SIRENA_TARGET_PID", "").strip()',
  'tip = os.environ.get("SIRENA_TARGET_IP", "").strip()',
  'data = {',
  '    "hostname": run(["hostname"], 120).strip(),',
  '    "uptime": run(["uptime"], 200).strip(),',
  '    "who": run(["who"], 1500).strip(),',
  '    "last": run(["last", "-n", "12"], 2000).strip(),',
  '    "top_processes": run(["ps", "-eo", "pid,ppid,user,%cpu,%mem,etime,args", "--sort=-%cpu"], 4000).strip(),',
  '    "sockets": run(["ss", "-tunapH"], 4500).strip(),',
  '    "timers": run(["systemctl", "list-timers", "--no-pager"], 2500).strip(),',
  '}',
  'if tpid.isdigit() and int(tpid) > 1:',
  '    data["target_process"] = run(["ps", "-fp", tpid, "-o", "pid,ppid,user,%cpu,%mem,lstart,args"], 1200).strip()',
  'if tip:',
  '    lines = [ln for ln in data["sockets"].splitlines() if tip in ln]',
  '    data["target_ip_sockets"] = "\\n".join(lines[:30])',
  'print(json.dumps(data, ensure_ascii=False))',
  'PYTRIAGE',
  '  printf "%s\\n" "$TRIAGE_END"',
  '  exit 0',
  'fi',
  '',
  'if [ "$MODE" = "protect" ]; then',
  "  /usr/bin/python3 -I - <<'PYPROTECT'",
  PERMISSIONS,
  'if not collector_permissions(True): raise SystemExit(1)',
  'print("protected")',
  'PYPROTECT',
  '  exit 0',
  'fi',
  'if [ "$MODE" = "hygiene" ]; then',
  '  printf "%s\\n" "$HYGIENE_START"',
  '  python3 - <<\'PYHYGIENE\'',
  'import json, os, re, shutil, subprocess',
  'checks = []',
  'def add(cid, title, status, weight, detail, fix=""):',
  '    checks.append({"id": cid, "title": title, "status": status, "weight": weight, "detail": detail, "fix": fix})',
  'sshd_t = ""',
  'ssh_source = "effective"',
  'try:',
  '    sshd_t = subprocess.check_output(["sshd", "-T"], text=True, stderr=subprocess.DEVNULL, timeout=5)',
  'except Exception:',
  '    try:',
  '        with open("/etc/ssh/sshd_config", "r", encoding="utf-8", errors="ignore") as f:',
  '            ssh_source = "file"',
  '            sshd_t = f.read()',
  '    except Exception:',
  '        pass',
  'def ssh_opt(name):',
  '    m = re.search(rf"^\\s*{name}\\s+(\\S+)", sshd_t, re.M | re.I)',
  '    return m.group(1).lower() if m else ""',
  'pw_auth = ssh_opt("passwordauthentication")',
  'if pw_auth == "no":',
  '    add("ssh_password_auth", "Вход по паролю SSH отключён", "pass", 20, "PasswordAuthentication = no")',
  'else:',
  '    add("ssh_password_auth", "Вход по паролю SSH", "fail", 20, f"PasswordAuthentication = {pw_auth or \'yes (по умолчанию)\'}", "Проверьте вход по ключу перед установкой PasswordAuthentication no")',
  'root_login = ssh_opt("permitrootlogin")',
  'if root_login in ("no", "prohibit-password", "without-password"):',
  '    add("ssh_root_login", "Ограничен вход root по SSH", "pass", 15, f"PermitRootLogin = {root_login}")',
  'else:',
  '    add("ssh_root_login", "Вход root по паролю SSH", "warn", 15, f"PermitRootLogin = {root_login or \'yes\'}", "Установите PermitRootLogin prohibit-password или no")',
  'ssh_port = ssh_opt("port") or "22"',
  'if ssh_port != "22":',
  '    add("ssh_port", "Нестандартный порт SSH", "pass", 10, f"Порт SSH: {ssh_port}")',
  'else:',
  '    add("ssh_port", "Стандартный порт SSH (22)", "warn", 10, "Порт 22 чаще сканируется ботами", "При возможности перенесите SSH на нестандартный порт")',
  'fw_ok = False',
  'fw_detail = "Не обнаружен активный фаервол"',
  'if shutil.which("ufw"):',
  '    try:',
  '        uo = subprocess.check_output(["ufw", "status"], text=True, stderr=subprocess.DEVNULL, timeout=4)',
  '        if "Status: active" in uo:',
  '            fw_ok = True',
  '            fw_detail = "UFW активен"',
  '    except Exception: pass',
  'if not fw_ok and shutil.which("nft"):',
  '    try:',
  '        no = subprocess.check_output(["nft", "list", "ruleset"], text=True, stderr=subprocess.DEVNULL, timeout=4)',
  '        if "policy drop" in no:',
  '            fw_ok = True',
  '            fw_detail = "nftables (policy drop)"',
  '    except Exception: pass',
  'if not fw_ok and shutil.which("iptables"):',
  '    try:',
  '        io = subprocess.check_output(["iptables", "-S", "INPUT"], text=True, stderr=subprocess.DEVNULL, timeout=4)',
  '        if "-P INPUT DROP" in io:',
  '            fw_ok = True',
  '            fw_detail = "iptables (INPUT DROP)"',
  '    except Exception: pass',
  'add("firewall", "Сетевой экран (Firewall)", "pass" if fw_ok else "warn", 20, fw_detail, "" if fw_ok else "Настройте UFW / nftables с политикой drop по умолчанию")',
  'f2b_active = False',
  'if shutil.which("fail2ban-client"):',
  '    f2b_active = subprocess.call(["systemctl", "is-active", "--quiet", "fail2ban"]) == 0',
  'add("fail2ban", "Защита Fail2ban", "pass" if f2b_active else "warn", 15, "Служба fail2ban активна" if f2b_active else "Fail2ban не установлен или остановлен", "" if f2b_active else "Установите и включите Fail2ban прямо из Сирены")',
  'auto_upd = os.path.isfile("/etc/apt/apt.conf.d/20auto-upgrades") or os.path.isfile("/etc/dnf/automatic.conf")',
  'add("auto_updates", "Автообновления безопасности", "pass" if auto_upd else "warn", 10, "Настроены" if auto_upd else "Конфиг unattended-upgrades / dnf-automatic не найден", "" if auto_upd else "Установите unattended-upgrades")',
  'reboot_req = os.path.isfile("/var/run/reboot-required")',
  'add("reboot_pending", "Ожидание перезагрузки ядра", "warn" if reboot_req else "pass", 10, "Требуется перезагрузка после обновлений" if reboot_req else "Перезагрузка не требуется")',
  PERMISSIONS,
  LINUX_CHECKS,
  'max_score = sum(c["weight"] for c in checks)',
  'score = sum(c["weight"] if c["status"] == "pass" else (c["weight"] // 2 if c["status"] == "warn" else 0) for c in checks)',
  AUDIT_FINGERPRINTS,
  'print(json.dumps({"score": score, "max_score": max_score, "checks": checks, "snapshots": snapshots}, ensure_ascii=False))',
  'PYHYGIENE',
  '  printf "%s\\n" "$HYGIENE_END"',
  '  exit 0',
  'fi',
  '',
  'if [ "$MODE" = "remove" ]; then',
  '  systemctl disable --now "$SERVICE" >/dev/null 2>&1 || true',
  '  rm -f "$UNIT_FILE" "$OLD_UNIT"',
  '  systemctl daemon-reload >/dev/null 2>&1 || true',
  '  if [ -f "$AUDIT_RULES" ]; then',
  '    rm -f "$AUDIT_RULES"',
  '    augenrules --load >/dev/null 2>&1 || true',
  '  fi',
  '  if command -v nft >/dev/null 2>&1; then',
  '    nft delete table inet sirena 2>/dev/null || true',
  '  fi',
  '  if command -v iptables >/dev/null 2>&1; then',
  '    while iptables -C INPUT -j SIRENA_BLOCK 2>/dev/null; do iptables -D INPUT -j SIRENA_BLOCK; done',
  '    iptables -F SIRENA_BLOCK 2>/dev/null || true',
  '    iptables -X SIRENA_BLOCK 2>/dev/null || true',
  '  fi',
  '  if command -v ip6tables >/dev/null 2>&1; then',
  '    while ip6tables -C INPUT -j SIRENA_BLOCK 2>/dev/null; do ip6tables -D INPUT -j SIRENA_BLOCK; done',
  '    ip6tables -F SIRENA_BLOCK 2>/dev/null || true',
  '    ip6tables -X SIRENA_BLOCK 2>/dev/null || true',
  '  fi',
  '  rm -rf "$BASE_DIR"',
  '  echo "REMOVED_OK"',
  '  exit 0',
  'fi',
].join('\n');

function nowIso() {
  return new Date().toISOString();
}

function clampInt(val, min, max, fallback) {
  const n = Number(val);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, Math.round(n)));
}

function parseJsonSafe(raw, fallback) {
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? parsed : fallback;
  } catch {
    return fallback;
  }
}

function extractMarked(output, startMarker, endMarker) {
  const s = String(output || '');
  const i1 = s.indexOf(startMarker);
  if (i1 === -1) return null;
  const from = i1 + startMarker.length;
  const i2 = s.indexOf(endMarker, from);
  if (i2 === -1) return null;
  return s.slice(from, i2).trim();
}

function isNonPublicIpv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a >= 224) return true;
  return false;
}

function isProtectedIp(ip, allowlist = []) {
  const clean = String(ip || '').trim().toLowerCase();
  const ver = isIP(clean);
  if (!ver) return true;
  if (ver === 4) {
    if (isNonPublicIpv4(clean)) return true;
  } else {
    if (clean === '::' || clean === '::1') return true;
    const mapped = clean.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (mapped) {
      if (isNonPublicIpv4(mapped[1])) return true;
    } else {
      const hexMapped = clean.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
      if (hexMapped) {
        const hi = parseInt(hexMapped[1], 16);
        const lo = parseInt(hexMapped[2], 16);
        const v4 = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
        if (isNonPublicIpv4(v4)) return true;
      } else {
        const firstHextet = parseInt(clean.split(':')[0] || '0', 16);
        // fc00::/7 (ULA), fe80::/10 (link-local), ff00::/8 (multicast)
        if ((firstHextet & 0xfe00) === 0xfc00) return true;
        if ((firstHextet & 0xffc0) === 0xfe80) return true;
        if ((firstHextet & 0xff00) === 0xff00) return true;
      }
    }
  }
  const canonical = ip => isIP(ip) === 6 && !ip.includes('%') ? new URL(`http://[${ip}]/`).hostname : ip;
  const normalized = canonical(clean);
  return allowlist.some(a => canonical(String(a).trim().toLowerCase()) === normalized);
}

function normalizeModules(raw) {
  const src = raw && typeof raw === 'object' ? raw : {};
  return {
    ssh: src.ssh !== false,
    auditd: src.auditd !== false,
    network: src.network !== false,
    fim: src.fim !== false,
    docker: src.docker !== false,
    systemd: src.systemd !== false,
    web: src.web !== false,
    services: src.services !== false,
    vpn: src.vpn !== false,
    docker_logs: src.docker_logs !== false,
  };
}

function sanitizeSingleLine(value, maxLen = 260) {
  return String(value ?? '').replace(/[\r\n\t]+/g, ' ').replace(/\s{2,}/g, ' ').trim().slice(0, maxLen);
}

function normalizeEventTimestamp(rawTs) {
  const fallback = nowIso();
  if (!rawTs) return fallback;
  const parsed = Date.parse(String(rawTs));
  if (!Number.isFinite(parsed)) return fallback;
  const now = Date.now();
  if (parsed > now + 5 * 60 * 1000 || parsed < now - 365 * 86400 * 1000) return fallback;
  return new Date(parsed).toISOString();
}

function normalizeEventIp(rawIp) {
  if (!rawIp) return null;
  const clean = String(rawIp).trim().slice(0, 64);
  return isIP(clean) ? clean : null;
}

function normalizeEventPort(rawPort) {
  return Number.isInteger(rawPort) && rawPort >= 1 && rawPort <= 65535 ? rawPort : null;
}

function serializeEventDetails(rawDetails) {
  const obj = rawDetails && typeof rawDetails === 'object' ? rawDetails : {};
  let serialized = '{}';
  try {
    serialized = JSON.stringify(obj);
  } catch {
    serialized = '{}';
  }
  if (serialized.length <= 16384) return serialized;
  return JSON.stringify({ truncated: true, preview: serialized.slice(0, 4096) });
}

function csvEscape(value) {
  let s = String(value ?? '');
  if (/^[=+\-@\t\r]/.test(s)) {
    s = `'${s}`;
  }
  if (/[",\r\n]/.test(s)) return `"${s.replace(/"/g, '""')}"`;
  return s;
}

export function register(ctx) {
  const { db, transaction, router, asyncHandler, HttpError, parseId, ssh, events, live, migration, telegram } = ctx;

  const importLastAudit = !db.prepare("PRAGMA table_info(plg_sirena_audit_history)").all().length;
  db.exec(`
    CREATE TABLE IF NOT EXISTS plg_sirena_windows_policy (
      host_id INTEGER PRIMARY KEY,threshold INTEGER NOT NULL,expected_rdp INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS plg_sirena_transitions (
      id INTEGER PRIMARY KEY, target TEXT NOT NULL, ts TEXT NOT NULL, warning INTEGER NOT NULL, title TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_transitions_target ON plg_sirena_transitions(target,id);
    CREATE TABLE IF NOT EXISTS plg_sirena_health (issue TEXT PRIMARY KEY);
    CREATE TABLE IF NOT EXISTS plg_sirena_nodes (
      server_id INTEGER PRIMARY KEY,
      installed INTEGER NOT NULL DEFAULT 0,
      agent_version TEXT NOT NULL DEFAULT '',
      auditd_mode TEXT NOT NULL DEFAULT 'unknown',
      firewall_backend TEXT NOT NULL DEFAULT 'none',
      modules_json TEXT NOT NULL DEFAULT '{}',
      last_cursor INTEGER NOT NULL DEFAULT 0,
      last_sync_at TEXT,
      last_error TEXT,
      status TEXT NOT NULL DEFAULT 'not_installed',
      installed_at TEXT,
      events_total INTEGER NOT NULL DEFAULT 0,
      open_alerts INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS plg_sirena_events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      server_id INTEGER NOT NULL,
      node_event_id INTEGER NOT NULL DEFAULT 0,
      ts TEXT NOT NULL,
      category TEXT NOT NULL,
      event_type TEXT NOT NULL,
      severity TEXT NOT NULL,
      title TEXT NOT NULL,
      summary TEXT NOT NULL DEFAULT '',
      src_ip TEXT,
      dst_ip TEXT,
      src_port INTEGER,
      dst_port INTEGER,
      username TEXT,
      pid INTEGER,
      process_name TEXT,
      cmdline TEXT,
      file_path TEXT,
      mitre_tactic TEXT,
      mitre_technique TEXT,
      count INTEGER NOT NULL DEFAULT 1,
      details_json TEXT NOT NULL DEFAULT '{}',
      raw_log TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_events_ts ON plg_sirena_events(ts DESC);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_events_srv_ts ON plg_sirena_events(server_id, ts DESC);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_events_sev_ts ON plg_sirena_events(severity, ts DESC);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_events_cat_ts ON plg_sirena_events(category, ts DESC);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_events_ip_ts ON plg_sirena_events(src_ip, ts DESC);

    CREATE TABLE IF NOT EXISTS plg_sirena_alerts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      server_id INTEGER NOT NULL,
      rule_id TEXT NOT NULL,
      fingerprint TEXT NOT NULL,
      severity TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'open',
      title TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      src_ip TEXT,
      username TEXT,
      pid INTEGER,
      process_name TEXT,
      mitre_tactic TEXT,
      mitre_technique TEXT,
      event_count INTEGER NOT NULL DEFAULT 1,
      sample_event_id INTEGER,
      first_seen_at TEXT NOT NULL,
      last_seen_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      notified_tg INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_alerts_status ON plg_sirena_alerts(status, last_seen_at DESC);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_alerts_srv ON plg_sirena_alerts(server_id, status);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_alerts_fp ON plg_sirena_alerts(fingerprint, status);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_alerts_source ON plg_sirena_alerts(server_id,src_ip,rule_id);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_alerts_first_seen ON plg_sirena_alerts(first_seen_at);

    CREATE TABLE IF NOT EXISTS plg_sirena_responses (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      alert_id INTEGER NOT NULL REFERENCES plg_sirena_alerts(id) ON DELETE CASCADE,
      actor TEXT NOT NULL,
      action TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_responses_alert ON plg_sirena_responses(alert_id, id);

    CREATE TABLE IF NOT EXISTS plg_sirena_audit_actions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      alert_id INTEGER,
      actor TEXT NOT NULL,
      action TEXT NOT NULL,
      detail TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_audit_actions_ts ON plg_sirena_audit_actions(created_at DESC, id DESC);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_audit_actions_alert ON plg_sirena_audit_actions(alert_id, id);

    CREATE TABLE IF NOT EXISTS plg_sirena_alert_events (
      alert_id INTEGER NOT NULL,
      event_id INTEGER NOT NULL,
      PRIMARY KEY (alert_id, event_id)
    );
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_alert_events_ev ON plg_sirena_alert_events(event_id);

    CREATE INDEX IF NOT EXISTS idx_plg_sirena_node_source ON plg_sirena_events(server_id, src_ip);
    CREATE TABLE IF NOT EXISTS plg_sirena_sources (
      server_id INTEGER NOT NULL, ip TEXT NOT NULL, country TEXT, asn INTEGER, provider TEXT,
      PRIMARY KEY(server_id, ip)
    );

    CREATE TABLE IF NOT EXISTS plg_sirena_automation (
      id INTEGER PRIMARY KEY AUTOINCREMENT, server_id INTEGER NOT NULL UNIQUE,
      name TEXT NOT NULL, threshold INTEGER NOT NULL, window_min INTEGER NOT NULL,
      min_nodes INTEGER NOT NULL, duration_min INTEGER NOT NULL, repeat_min INTEGER NOT NULL,
      limit_hour INTEGER NOT NULL, mode TEXT NOT NULL DEFAULT 'off', started_at TEXT NOT NULL, revision TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS plg_sirena_decisions (
      id INTEGER PRIMARY KEY AUTOINCREMENT, rule_id INTEGER NOT NULL, name TEXT NOT NULL,
      server_id INTEGER NOT NULL, ip TEXT NOT NULL, alert_id INTEGER NOT NULL, hits INTEGER NOT NULL,
      minutes INTEGER NOT NULL, outcome TEXT NOT NULL, detail TEXT NOT NULL, ts TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_decisions_ts ON plg_sirena_decisions(ts);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_decisions_rule ON plg_sirena_decisions(rule_id,ip,ts);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_decisions_node ON plg_sirena_decisions(server_id,ts);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_decisions_ip ON plg_sirena_decisions(server_id,ip,ts);
    CREATE TABLE IF NOT EXISTS plg_sirena_blocks (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      server_id INTEGER NOT NULL,
      ip TEXT NOT NULL,
      reason TEXT NOT NULL DEFAULT '',
      backend TEXT NOT NULL DEFAULT 'iptables',
      expires_at TEXT,
      created_at TEXT NOT NULL,
      created_by TEXT NOT NULL DEFAULT 'manual',
      active INTEGER NOT NULL DEFAULT 1,
      UNIQUE(server_id, ip)
    );

    CREATE INDEX IF NOT EXISTS idx_plg_sirena_active_ip ON plg_sirena_blocks(active, ip, created_at);
    CREATE TABLE IF NOT EXISTS plg_sirena_block_history (
      id INTEGER PRIMARY KEY AUTOINCREMENT, server_id INTEGER NOT NULL, ip TEXT NOT NULL,
      action TEXT NOT NULL, actor TEXT NOT NULL, reason TEXT NOT NULL, expires_at TEXT, ts TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_history_ip ON plg_sirena_block_history(ip, id);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_history_ts ON plg_sirena_block_history(ts);

    CREATE TABLE IF NOT EXISTS plg_sirena_exclusions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      action TEXT NOT NULL DEFAULT 'suppress_alerts',
      server_id INTEGER,
      rule_id TEXT,
      category TEXT,
      event_type TEXT,
      src_ip TEXT,
      username TEXT,
      process_name TEXT,
      cmdline_contains TEXT,
      file_path_contains TEXT,
      title_contains TEXT,
      enabled INTEGER NOT NULL DEFAULT 1,
      hit_count INTEGER NOT NULL DEFAULT 0,
      last_hit_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS plg_sirena_alert_notes (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      alert_id INTEGER NOT NULL REFERENCES plg_sirena_alerts(id) ON DELETE CASCADE,
      actor TEXT NOT NULL,
      kind TEXT NOT NULL DEFAULT 'note',
      title TEXT NOT NULL DEFAULT '',
      content TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_sirena_alert_notes_alert ON plg_sirena_alert_notes(alert_id, created_at);

    CREATE TABLE IF NOT EXISTS plg_sirena_node_ports (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      server_id INTEGER NOT NULL,
      protocol TEXT NOT NULL,
      bind_addr TEXT NOT NULL,
      port INTEGER NOT NULL,
      pid INTEGER,
      process_name TEXT NOT NULL DEFAULT '',
      cmdline TEXT NOT NULL DEFAULT '',
      docker_container TEXT NOT NULL DEFAULT '',
      external INTEGER NOT NULL DEFAULT 0,
      first_seen_at TEXT NOT NULL,
      last_seen_at TEXT NOT NULL,
      UNIQUE(server_id, protocol, bind_addr, port)
    );
    CREATE INDEX IF NOT EXISTS idx_sirena_node_ports_srv ON plg_sirena_node_ports(server_id, port);

    CREATE TABLE IF NOT EXISTS plg_sirena_port_baselines (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      server_id INTEGER NOT NULL,
      protocol TEXT NOT NULL,
      port INTEGER NOT NULL,
      process_name TEXT NOT NULL DEFAULT '',
      comment TEXT NOT NULL DEFAULT '',
      created_by TEXT NOT NULL DEFAULT 'admin',
      created_at TEXT NOT NULL,
      UNIQUE(server_id, protocol, port)
    );

    CREATE TABLE IF NOT EXISTS plg_sirena_node_fail2ban (
      server_id INTEGER PRIMARY KEY,
      installed INTEGER NOT NULL DEFAULT 0,
      running INTEGER NOT NULL DEFAULT 0,
      version TEXT NOT NULL DEFAULT '',
      config_json TEXT NOT NULL DEFAULT '{}',
      jails_json TEXT NOT NULL DEFAULT '[]',
      last_checked_at TEXT,
      last_error TEXT
    );

    CREATE TABLE IF NOT EXISTS plg_sirena_reports (
      kind TEXT PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 0, hour INTEGER NOT NULL DEFAULT 9,
      slot TEXT, attempts INTEGER NOT NULL DEFAULT 0, tried_at TEXT, sent_at TEXT
    );
    INSERT OR IGNORE INTO plg_sirena_reports(kind) VALUES ('daily'), ('weekly');

    CREATE TABLE IF NOT EXISTS plg_sirena_audit_policy (
      server_id INTEGER PRIMARY KEY, hours INTEGER NOT NULL, drop_points INTEGER NOT NULL,
      next_at TEXT, error INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS plg_sirena_collector_baseline (
      server_id INTEGER PRIMARY KEY, collector TEXT, unit TEXT
    );
    CREATE TABLE IF NOT EXISTS plg_sirena_audit_baseline (
      server_id INTEGER PRIMARY KEY, ssh TEXT, firewall TEXT, users_json TEXT
    );
    CREATE TABLE IF NOT EXISTS plg_sirena_audit_history (
      id INTEGER PRIMARY KEY AUTOINCREMENT,server_id INTEGER NOT NULL,score INTEGER NOT NULL,
      checked_at TEXT NOT NULL,delta INTEGER,changes_json TEXT NOT NULL,source TEXT NOT NULL,delivery TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_history_node ON plg_sirena_audit_history(server_id,id);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_history_checked ON plg_sirena_audit_history(checked_at);
    CREATE TABLE IF NOT EXISTS plg_sirena_node_hygiene (
      server_id INTEGER PRIMARY KEY,
      score INTEGER NOT NULL DEFAULT 0,
      max_score INTEGER NOT NULL DEFAULT 100,
      checks_json TEXT NOT NULL DEFAULT '[]',
      checked_at TEXT
    );

    CREATE TABLE IF NOT EXISTS plg_sirena_custom_rules (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 1,
      server_id INTEGER,
      category TEXT,
      event_type TEXT,
      match_text TEXT NOT NULL DEFAULT '',
      threshold INTEGER NOT NULL DEFAULT 1,
      window_sec INTEGER NOT NULL DEFAULT 300,
      severity TEXT NOT NULL DEFAULT 'medium',
      mitre_tactic TEXT,
      mitre_technique TEXT,
      notify_tg INTEGER NOT NULL DEFAULT 1,
      hit_count INTEGER NOT NULL DEFAULT 0,
      last_hit_at TEXT,
      created_at TEXT NOT NULL
    );
  `);

  function addColumn(table, column, def) {
    const cols = db.prepare(`PRAGMA table_info(${table})`).all();
    if (!cols.some((c) => c.name === column)) {
      db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${def}`);
    }
  }

  if (!db.prepare('PRAGMA table_info(plg_sirena_blocks)').all().some(c => c.name === 'country')) {
    transaction(() => {
      db.exec(`ALTER TABLE plg_sirena_blocks ADD COLUMN country TEXT;
        INSERT INTO plg_sirena_block_history(server_id, ip, action, actor, reason, expires_at, ts)
        SELECT server_id, ip, 'Блокировка до 1.5', created_by, reason, expires_at, created_at FROM plg_sirena_blocks;`);
    });
  }
  addColumn('plg_sirena_alerts', 'is_manual', 'INTEGER NOT NULL DEFAULT 0');
  addColumn('plg_sirena_alerts', 'hypothesis', "TEXT NOT NULL DEFAULT ''");
  addColumn('plg_sirena_alerts', 'resolution_note', "TEXT NOT NULL DEFAULT ''");
  addColumn('plg_sirena_alerts', 'tags_json', "TEXT NOT NULL DEFAULT '[]'");
  addColumn('plg_sirena_alert_events', 'link_source', "TEXT NOT NULL DEFAULT 'auto'");
  addColumn('plg_sirena_alert_events', 'linked_at', "TEXT NOT NULL DEFAULT ''");
  addColumn('plg_sirena_alert_events', 'note', "TEXT NOT NULL DEFAULT ''");
  if (importLastAudit) db.exec(`INSERT INTO plg_sirena_audit_history(server_id, score, checked_at, delta, changes_json, source)
    SELECT h.server_id, CAST(ROUND(h.score*100.0/h.max_score) AS INTEGER), h.checked_at, NULL, '[]', 'import'
    FROM plg_sirena_node_hygiene h WHERE h.max_score>0 AND h.checked_at IS NOT NULL
    AND NOT EXISTS (SELECT 1 FROM plg_sirena_audit_history a WHERE a.server_id=h.server_id)
    AND NOT EXISTS (SELECT 1 FROM plg_sirena_audit_baseline b WHERE b.server_id=h.server_id)
    AND h.checked_at >= strftime('%Y-%m-%dT%H:%M:%fZ','now','-90 days')`);
  addColumn('plg_sirena_events', 'auto_since', 'TEXT');
  addColumn('plg_sirena_events', 'incident_tags', "TEXT NOT NULL DEFAULT ''");

  // Backfill incident_tags для уже связанных событий
  try {
    db.exec(`
      UPDATE plg_sirena_events
      SET incident_tags = COALESCE((
        SELECT GROUP_CONCAT('inc:' || alert_id, ',')
        FROM (SELECT DISTINCT alert_id FROM plg_sirena_alert_events ae WHERE ae.event_id = plg_sirena_events.id ORDER BY alert_id ASC)
      ), '')
      WHERE incident_tags = '' AND id IN (SELECT DISTINCT event_id FROM plg_sirena_alert_events)
    `);
  } catch { /* ignore on older sqlite builds */ }

  function loadEnabledExclusions() {
    return db.prepare('SELECT * FROM plg_sirena_exclusions WHERE enabled = 1 ORDER BY id ASC').all();
  }

  function exclusionMatches(ex, serverId, item, ruleId = null) {
    if (ex.server_id !== null && ex.server_id !== undefined && Number(ex.server_id) !== Number(serverId)) return false;
    if (ex.rule_id && ruleId !== null && ex.rule_id !== ruleId) return false;
    if (ex.rule_id && ruleId === null && item.rule_id && ex.rule_id !== item.rule_id) return false;
    if (ex.rule_id && ruleId === null && !item.rule_id) return false;
    if (ex.category && item.category !== ex.category) return false;
    if (ex.event_type && item.event_type !== ex.event_type) return false;
    if (ex.src_ip && (item.src_ip || '') !== ex.src_ip) return false;
    if (ex.username && (item.username || '') !== ex.username) return false;
    if (ex.process_name && (item.process_name || '') !== ex.process_name) return false;
    if (ex.cmdline_contains && !String(item.cmdline || item.description || '').toLowerCase().includes(ex.cmdline_contains.toLowerCase())) return false;
    if (ex.file_path_contains && !String(item.file_path || item.title || '').toLowerCase().includes(ex.file_path_contains.toLowerCase())) return false;
    if (ex.title_contains && !String(item.title || '').toLowerCase().includes(ex.title_contains.toLowerCase())) return false;
    return true;
  }

  function findMatchingExclusion(exclusions, actionFilter, serverId, item, ruleId = null) {
    for (const ex of exclusions) {
      if (actionFilter && ex.action !== actionFilter) continue;
      if (exclusionMatches(ex, serverId, item, ruleId)) {
        db.prepare('UPDATE plg_sirena_exclusions SET hit_count = hit_count + 1, last_hit_at = ? WHERE id = ?').run(nowIso(), ex.id);
        return ex;
      }
    }
    return null;
  }

  function requireAdmin(req) {
    if (req.user?.role !== 'admin') {
      throw new HttpError(403, 'Недостаточно прав (требуется администратор)');
    }
  }

  function requireOperator(req) {
    if (req.user?.role !== 'admin' && req.user?.role !== 'operator') {
      throw new HttpError(403, 'Недостаточно прав (гостевой режим)');
    }
  }

  function operatorActor(req) {
    return sanitizeSingleLine(req?.user?.username || 'admin', 80) || 'admin';
  }

  function recordAuditAction(alertId, actor, action, detail, createdAt = nowIso()) {
    const normalizedAlertId = Number.isInteger(Number(alertId)) && Number(alertId) > 0 ? Number(alertId) : null;
    db.prepare(`
      INSERT INTO plg_sirena_audit_actions (alert_id, actor, action, detail, created_at)
      VALUES (?, ?, ?, ?, ?)
    `).run(
      normalizedAlertId,
      sanitizeSingleLine(actor || 'system', 80) || 'system',
      sanitizeSingleLine(action || 'action', 64) || 'action',
      sanitizeSingleLine(detail || '', 600),
      createdAt,
    );
  }

  function incidentAuditDetail(alert, fromStatus, toStatus, extra = '') {
    const ip = alert.src_ip ? `, IP ${alert.src_ip}` : '';
    const base = `Инцидент #${alert.id} «${alert.title}» (нода #${alert.server_id}${ip}): статус ${fromStatus} → ${toStatus}`;
    return sanitizeSingleLine(`${base}${extra ? `. ${extra}` : ''}`, 600);
  }

  function getSettings() {
    const stored = parseJsonSafe(ctx.getSetting(SETTINGS_KEY) || '{}', {});
    const allowlist = Array.isArray(stored.allowlist_ips)
      ? stored.allowlist_ips.map((x) => String(x || '').trim()).filter((x) => isIP(x))
      : [];
    const tgSev = ['off', 'critical', 'high', 'medium'].includes(stored.telegram_min_severity)
      ? stored.telegram_min_severity
      : DEFAULT_SETTINGS.telegram_min_severity;
    return {
      poll_interval_sec: clampInt(stored.poll_interval_sec, 10, 300, DEFAULT_SETTINGS.poll_interval_sec),
      retention_days: clampInt(stored.retention_days, 1, 90, DEFAULT_SETTINGS.retention_days),
      max_events: clampInt(stored.max_events, 5000, 500000, DEFAULT_SETTINGS.max_events),
      telegram_min_severity: tgSev,
      ssh_bruteforce_threshold: clampInt(stored.ssh_bruteforce_threshold, 3, 200, DEFAULT_SETTINGS.ssh_bruteforce_threshold),
      port_scan_threshold: clampInt(stored.port_scan_threshold, 5, 500, DEFAULT_SETTINGS.port_scan_threshold),
      allowlist_ips: [...new Set(allowlist)],
      ignore_panel_ssh: stored.ignore_panel_ssh !== false,
    };
  }

  function saveSettings(patch) {
    const cur = getSettings();
    const allowlist = Array.isArray(patch.allowlist_ips)
      ? patch.allowlist_ips.map((x) => String(x || '').trim()).filter((x) => isIP(x))
      : cur.allowlist_ips;
    const tgSev = ['off', 'critical', 'high', 'medium'].includes(patch.telegram_min_severity)
      ? patch.telegram_min_severity
      : cur.telegram_min_severity;
    const next = {
      poll_interval_sec: clampInt(patch.poll_interval_sec, 10, 300, cur.poll_interval_sec),
      retention_days: clampInt(patch.retention_days, 1, 90, cur.retention_days),
      max_events: clampInt(patch.max_events, 5000, 500000, cur.max_events),
      telegram_min_severity: tgSev,
      ssh_bruteforce_threshold: clampInt(patch.ssh_bruteforce_threshold, 3, 200, cur.ssh_bruteforce_threshold),
      port_scan_threshold: clampInt(patch.port_scan_threshold, 5, 500, cur.port_scan_threshold),
      allowlist_ips: [...new Set(allowlist)],
      ignore_panel_ssh: patch.ignore_panel_ssh !== undefined ? Boolean(patch.ignore_panel_ssh) : cur.ignore_panel_ssh,
    };
    ctx.setSetting(SETTINGS_KEY, JSON.stringify(next));
    return next;
  }

  function loadLocalServer(serverId) {
    const server = db.prepare('SELECT * FROM servers WHERE id = ?').get(serverId);
    if (!server) throw new HttpError(404, 'Сервер не найден');
    if (server.remote_panel_id) {
      throw new HttpError(400, 'Партнёрские ноды не поддерживают установку Сирены');
    }
    return server;
  }

  function logEvent(level, message, serverId) {
    try {
      events.log(level, 'sirena', String(message || ''), serverId ? { kind: 'server', id: serverId } : undefined);
    } catch {
      // не ломаем операцию из-за журнала событий
    }
  }

  function notifyLive() {
    try {
      live.notify(['servers']);
    } catch {
      // noop
    }
  }

  async function runNodeScript(server, envVars, timeoutMs = 90000, payloadObj = null, isUpgrade = false) {
    if (ctx.agent) {
      // Only data fields cross WSS. The collector and deployment scripts are local to the pinned worker.
      const mode = envVars.SIRENA_MODE;
      const operation = mode === 'install' ? (isUpgrade ? 'update' : 'install') : mode === 'remove' ? 'remove'
        : ['pull', 'status', 'ports', 'logs', 'hygiene', 'inventory', 'triage', 'fail2ban-status'].includes(mode) ? 'inspect' : 'apply';
      const payload = {
        mode,
        config: payloadObj?.config,
        version: mode === 'install' ? AGENT_VERSION : undefined,
        fail2ban: mode === 'fail2ban-install' ? payloadObj : undefined,
        cursor: envVars.SIRENA_CURSOR, limit: envVars.SIRENA_LIMIT, lookup: envVars.SIRENA_LOOKUP,
        lines: envVars.SIRENA_LOG_LINES, ip: envVars.SIRENA_TARGET_IP, user: envVars.SIRENA_TARGET_USER,
        pid: envVars.SIRENA_TARGET_PID, backend: envVars.SIRENA_BACKEND, automatic: envVars.SIRENA_AUTOMATIC,
        jail: envVars.SIRENA_F2B_JAIL, stop: envVars.SIRENA_F2B_STOP,
      };
      const result = await ctx.agent.run(server, operation, payload);
      if (result !== null) {
        if (result.code !== 0) throw new HttpError(502, 'Агент не выполнил операцию Сирены. Проверьте версию исполнителя и состояние службы.');
        return result.stdout || '';
      }
    }
    const creds = ssh.getCredentials(server);
    const exports = Object.entries(envVars)
      .filter(([, v]) => v !== undefined && v !== null)
      .map(([k, v]) => `${k}=${ssh.shellQuote(String(v))}`)
      .join(' ');
    const sudoPrefix = ssh.sudo(creds);
    let cmd;
    let stdinData = DEPLOY_SCRIPT;
    if (payloadObj !== null) {
      const payloadB64 = Buffer.from(JSON.stringify(payloadObj), 'utf8').toString('base64');
      stdinData = `${DEPLOY_SCRIPT}\n@@DEMENTIA_SIRENA_PAYLOAD@@\n${payloadB64}\n`;
      // Большой payload (AGENT_SCRIPT + config > 128 КБ) нельзя передавать через переменную окружения:
      // Linux ограничивает один элемент argv/envp лимитом MAX_ARG_STRLEN (128 КБ → "Argument list too long").
      // Разделяем поток stdin во временные файлы (umask 077) и передаём путь через SIRENA_PAYLOAD_FILE.
      const wrapper = [
        'set -e',
        'umask 077',
        'd=$(mktemp -d /tmp/.sirena-run.XXXXXX)',
        'trap \'rm -rf "$d"\' EXIT',
        'awk -v s="$d/script.sh" -v p="$d/payload.b64" \'/^@@DEMENTIA_SIRENA_PAYLOAD@@$/{f=1;next}{print > (f?p:s)}\'',
        'SIRENA_PAYLOAD_FILE="$d/payload.b64" bash "$d/script.sh"',
      ].join('; ');
      cmd = `${sudoPrefix}env ${exports} bash -c ${ssh.shellQuote(wrapper)}`;
    } else {
      cmd = `${sudoPrefix}env ${exports} bash -s`;
    }
    const res = await ssh.executeCommand(creds, cmd, { input: stdinData, timeoutMs });
    if (res.code !== 0) {
      const msg = (res.stderr || res.stdout || `exit code ${res.code}`).trim().slice(0, 400);
      throw new HttpError(502, `Ошибка выполнения на ноде «${server.name}»: ${msg}`);
    }
    return res.stdout || '';
  }

  async function detectPanelClientIp(server) {
    if (ctx.agent?.enabled(server)) {
      // An ambiguous address cannot be safely excluded from automatic blocks.
      const url = ctx.agent.panelUrl(server);
      if (!url) return null;
      try {
        const name = new URL(url).hostname.replace(/^\[|\]$/g, '');
        if (isIP(name)) return name;
        const addresses = new Set((await lookup(name, { all: true })).map(entry => entry.address));
        return addresses.size === 1 ? [...addresses][0] : null;
      } catch {
        return null;
      }
    }
    try {
      const creds = ssh.getCredentials(server);
      const res = await ssh.executeCommand(creds, 'printf "%s" "${SSH_CLIENT%% *}"', { timeoutMs: 10000 });
      const ip = String(res.stdout || '').trim();
      return isIP(ip) ? ip : null;
    } catch {
      return null;
    }
  }

  async function agentConfig(server, modules) {
    const panelIp = await detectPanelClientIp(server);
    const settings = getSettings();
    return {
      modules,
      allowlist_ips: [...new Set([...settings.allowlist_ips, ...(panelIp && settings.ignore_panel_ssh ? [panelIp] : [])])],
      ssh_bruteforce_threshold: settings.ssh_bruteforce_threshold,
      port_scan_threshold: settings.port_scan_threshold,
      ignore_panel_ssh: settings.ignore_panel_ssh,
    };
  }

  function readAgentReply(stdout, cursor = null) {
    const raw = cursor === null
      ? extractMarked(stdout, STATUS_START, STATUS_END)
      : extractMarked(stdout, PULL_START, PULL_END);
    const data = parseJsonSafe(raw, null);
    const invalid = () => new HttpError(502, 'Некорректный ответ агента Сирены');
    if (typeof data?.running !== 'boolean' || typeof data.auditd_mode !== 'string') throw invalid();
    if (cursor === null) {
      if (typeof data.agent_version !== 'string' || !data.agent_version ||
          typeof data.firewall_backend !== 'string') throw invalid();
    } else {
      if (!Array.isArray(data.events) || data.events.length > 500) throw invalid();
      let maxId = cursor;
      for (const event of data.events) {
        if (!Number.isSafeInteger(event?.id) || event.id <= cursor) throw invalid();
        maxId = Math.max(maxId, event.id);
      }
      if (data.cursor !== maxId) throw invalid();
    }
    return data;
  }

  function refreshNodeCounters(serverId) {
    const evRow = db.prepare('SELECT COUNT(*) AS c FROM plg_sirena_events WHERE server_id = ?').get(serverId);
    const alRow = db.prepare("SELECT COUNT(*) AS c FROM plg_sirena_alerts WHERE server_id = ? AND status = 'open'").get(serverId);
    db.prepare('UPDATE plg_sirena_nodes SET events_total = ?, open_alerts = ? WHERE server_id = ?')
      .run(Number(evRow?.c || 0), Number(alRow?.c || 0), serverId);
  }

  function shouldNotifyTg(severity, settings) {
    if (settings.telegram_min_severity === 'off') return false;
    return (SEVERITY_ORDER[severity] ?? 0) >= (SEVERITY_ORDER[settings.telegram_min_severity] ?? 3);
  }

  function parseEventAlertIds(incidentTags) {
    const raw = String(incidentTags || '');
    if (!raw) return [];
    const out = [];
    for (const part of raw.split(',')) {
      const m = part.trim().match(/^inc:(\d+)$/);
      if (m) out.push(Number(m[1]));
    }
    return out;
  }

  function syncEventIncidentTags(eventId) {
    const eid = Number(eventId);
    if (!Number.isInteger(eid) || eid <= 0) return;
    const rows = db.prepare('SELECT DISTINCT alert_id FROM plg_sirena_alert_events WHERE event_id = ? ORDER BY alert_id ASC').all(eid);
    const tags = rows.map((r) => `inc:${Number(r.alert_id)}`).join(',');
    db.prepare('UPDATE plg_sirena_events SET incident_tags = ? WHERE id = ?').run(tags, eid);
  }

  function syncAlertIncidentTags(alertId) {
    const aid = Number(alertId);
    if (!Number.isInteger(aid) || aid <= 0) return;
    const rows = db.prepare('SELECT DISTINCT event_id FROM plg_sirena_alert_events WHERE alert_id = ?').all(aid);
    for (const r of rows) syncEventIncidentTags(r.event_id);
  }

  function linkAlertEvent(alertId, eventId) {
    const aid = Number(alertId);
    const eid = Number(eventId);
    if (!Number.isInteger(aid) || aid <= 0 || !Number.isInteger(eid) || eid <= 0) return;
    db.prepare('INSERT OR IGNORE INTO plg_sirena_alert_events (alert_id, event_id) VALUES (?, ?)').run(aid, eid);
    syncEventIncidentTags(eid);
  }

  function upsertAlert(server, data, settings, exclusions = null) {
    const activeExclusions = exclusions || loadEnabledExclusions();
    if (findMatchingExclusion(activeExclusions, 'suppress_alerts', server.id, data, data.rule_id)) {
      return { created: false, id: null };
    }
    const now = nowIso();
    const existing = db.prepare(
      "SELECT * FROM plg_sirena_alerts WHERE fingerprint = ? AND status NOT IN ('resolved', 'false_positive') ORDER BY id DESC LIMIT 1"
    ).get(data.fingerprint);

    if (existing) {
      const escalated = (SEVERITY_ORDER[data.severity] ?? 0) > (SEVERITY_ORDER[existing.severity] ?? 0);
      const nextSev = escalated ? data.severity : existing.severity;
      db.prepare(`
        UPDATE plg_sirena_alerts
        SET severity = ?, event_count = event_count + ?, last_seen_at = ?, updated_at = ?, description = ?, sample_event_id = COALESCE(?, sample_event_id)
        WHERE id = ?
      `).run(nextSev, Number(data.count || 1), now, now, data.description || existing.description, data.sample_event_id ?? null, existing.id);
      linkAlertEvent(existing.id, data.sample_event_id);
      if (escalated && !existing.notified_tg && shouldNotifyTg(nextSev, settings)) {
        sendAlertTg(server, { ...existing, severity: nextSev, title: data.title, description: data.description });
        db.prepare('UPDATE plg_sirena_alerts SET notified_tg = 1 WHERE id = ?').run(existing.id);
      }
      return { created: false, id: Number(existing.id) };
    }

    const res = db.prepare(`
      INSERT INTO plg_sirena_alerts
        (server_id, rule_id, fingerprint, severity, status, title, description, src_ip, username, pid, process_name, mitre_tactic, mitre_technique, event_count, sample_event_id, first_seen_at, last_seen_at, updated_at, notified_tg)
      VALUES (?, ?, ?, ?, 'open', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
    `).run(
      server.id, data.rule_id, data.fingerprint, data.severity,
      data.title, data.description || '', data.src_ip || null, data.username || null,
      data.pid ?? null, data.process_name || null, data.mitre_tactic || null, data.mitre_technique || null,
      Number(data.count || 1), data.sample_event_id ?? null, now, now, now
    );
    const alertId = Number(res.lastInsertRowid);
    linkAlertEvent(alertId, data.sample_event_id);

    if (shouldNotifyTg(data.severity, settings)) {
      sendAlertTg(server, data);
      db.prepare('UPDATE plg_sirena_alerts SET notified_tg = 1 WHERE id = ?').run(alertId);
    }
    return { created: true, id: alertId };
  }

  function sendAlertTg(server, alert) {
    try {
      const lines = [
        `🚨 Сирена SIEM [${sanitizeSingleLine(alert.severity, 16).toUpperCase()}]`,
        `Нода: ${sanitizeSingleLine(server.name, 80)} (${sanitizeSingleLine(server.host, 80)})`,
        `Инцидент: ${sanitizeSingleLine(alert.title, 180)}`,
      ];
      if (alert.src_ip) lines.push(`IP: ${sanitizeSingleLine(alert.src_ip, 64)}`);
      if (alert.username) lines.push(`Пользователь: ${sanitizeSingleLine(alert.username, 64)}`);
      if (alert.process_name) lines.push(`Процесс: ${sanitizeSingleLine(alert.process_name, 80)}${alert.pid ? ` (PID ${Number(alert.pid)})` : ''}`);
      if (alert.mitre_technique) lines.push(`MITRE: ${sanitizeSingleLine(alert.mitre_technique, 32)}`);
      if (alert.description) lines.push(sanitizeSingleLine(alert.description, 260));
      Promise.resolve(telegram.notify(lines.join('\n'))).catch(() => {});
    } catch {
      // ignore telegram errors
    }
  }

  function isIpBannedByFail2ban(serverId, ip, batchFail2banState = null) {
    if (!ip) return false;
    if (batchFail2banState && batchFail2banState.has(ip)) {
      return batchFail2banState.get(ip) === 'ban';
    }
    const dayAgo = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
    const lastF2b = db.prepare(`
      SELECT event_type FROM plg_sirena_events
      WHERE server_id = ? AND src_ip = ? AND event_type IN ('fail2ban_ban', 'fail2ban_unban') AND ts >= ?
      ORDER BY id DESC LIMIT 1
    `).get(serverId, ip, dayAgo);
    if (lastF2b) {
      return lastF2b.event_type === 'fail2ban_ban';
    }
    const snap = db.prepare('SELECT running, jails_json FROM plg_sirena_node_fail2ban WHERE server_id = ?').get(serverId);
    if (snap && Number(snap.running) === 1) {
      const jails = parseJsonSafe(snap.jails_json || '[]', []);
      if (Array.isArray(jails)) {
        for (const j of jails) {
          if (Array.isArray(j?.banned_ips) && j.banned_ips.includes(ip)) return true;
        }
      }
    }
    return false;
  }

  function correlateEvent(server, ev, insertedId, settings, exclusions = null, customRulesList = null, batchFail2banState = null) {
    let created = 0;
    const tenMinAgo = new Date(Date.now() - 10 * 60 * 1000).toISOString();
    const thirtyMinAgo = new Date(Date.now() - 30 * 60 * 1000).toISOString();
    const emitAlert = (data, effSettings = settings) => upsertAlert(server, data, effSettings, exclusions);

    if (ev.event_type === 'ssh_failed' && ev.src_ip) {
      if (!isIpBannedByFail2ban(server.id, ev.src_ip, batchFail2banState)) {
        const row = db.prepare(`
          SELECT COALESCE(SUM(count), 0) AS total FROM plg_sirena_events
          WHERE server_id = ? AND event_type = 'ssh_failed' AND src_ip = ? AND ts >= ?
        `).get(server.id, ev.src_ip, tenMinAgo);
        const total = Number(row?.total || 0);
        if (total >= settings.ssh_bruteforce_threshold) {
          const res = upsertAlert(server, {
            rule_id: 'ssh_bruteforce',
            fingerprint: `ssh_bf:${server.id}:${ev.src_ip}`,
            severity: total >= settings.ssh_bruteforce_threshold * 3 ? 'critical' : 'high',
            title: `Перебор паролей SSH с ${ev.src_ip}`,
            description: `Зафиксировано ${total} неудачных попыток входа за 10 мин. ${ev.summary || ''}`.trim(),
            src_ip: ev.src_ip,
            username: ev.username,
            process_name: 'sshd',
            mitre_tactic: 'Credential Access',
            mitre_technique: 'T1110',
            count: ev.count || 1,
            sample_event_id: insertedId,
          }, settings);
          if (res.id) {
            db.prepare(`
              INSERT OR IGNORE INTO plg_sirena_alert_events (alert_id, event_id)
              SELECT ?, id FROM plg_sirena_events
              WHERE server_id = ? AND event_type = 'ssh_failed' AND src_ip = ? AND ts >= ?
            `).run(res.id, server.id, ev.src_ip, tenMinAgo);
            syncAlertIncidentTags(res.id);
          }
          if (res.created) created++;
        }
      }
    }

    if (ev.event_type === 'ssh_login' && ev.src_ip) {
      const prevFails = db.prepare(`
        SELECT COALESCE(SUM(count), 0) AS total FROM plg_sirena_events
        WHERE server_id = ? AND event_type = 'ssh_failed' AND src_ip = ? AND ts >= ?
      `).get(server.id, ev.src_ip, thirtyMinAgo);
      if (Number(prevFails?.total || 0) >= 3) {
        const res = upsertAlert(server, {
          rule_id: 'ssh_compromise_suspected',
          fingerprint: `ssh_comp:${server.id}:${ev.src_ip}:${ev.username || ''}`,
          severity: 'critical',
          title: `Успешный вход SSH после серии неудачных попыток (${ev.src_ip})`,
          description: `Пользователь ${ev.username || '?'} вошёл после ${prevFails.total} неудачных попыток за 30 мин.`,
          src_ip: ev.src_ip,
          username: ev.username,
          process_name: 'sshd',
          mitre_tactic: 'Initial Access',
          mitre_technique: 'T1078',
          count: 1,
          sample_event_id: insertedId,
        }, settings);
        if (res.id) {
          db.prepare(`
            INSERT OR IGNORE INTO plg_sirena_alert_events (alert_id, event_id)
            SELECT ?, id FROM plg_sirena_events
            WHERE server_id = ? AND event_type = 'ssh_failed' AND src_ip = ? AND ts >= ?
          `).run(res.id, server.id, ev.src_ip, thirtyMinAgo);
          syncAlertIncidentTags(res.id);
        }
        if (res.created) created++;
      }
    }

    if (ev.event_type === 'suspicious_exec') {
      const cmdBin = String(ev.cmdline || '').trim().split(/\s+/)[0] || '';
      const fpBin = (ev.process_name || cmdBin || 'exec').slice(0, 64);
      if (upsertAlert(server, {
        rule_id: 'suspicious_exec',
        fingerprint: `susp_exec:${server.id}:${fpBin}:${(ev.username || '').slice(0, 32)}`,
        severity: ev.severity === 'critical' ? 'critical' : 'high',
        title: ev.title || 'Подозрительное выполнение команды',
        description: ev.cmdline || ev.summary || '',
        username: ev.username,
        pid: ev.pid,
        process_name: ev.process_name,
        mitre_tactic: ev.mitre_tactic || 'Execution',
        mitre_technique: ev.mitre_technique || 'T1059',
        count: 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (ev.event_type === 'fim_modified' || ev.event_type === 'fim_created' || ev.event_type === 'fim_deleted') {
      const isCrit = ev.severity === 'critical';
      const fimKey = String(ev.file_path || ev.title || '').slice(0, 120);
      if (upsertAlert(server, {
        rule_id: 'fim_critical',
        fingerprint: `fim:${server.id}:${fimKey}`,
        severity: isCrit ? 'critical' : 'high',
        title: ev.title,
        description: ev.summary || '',
        mitre_tactic: ev.mitre_tactic || 'Persistence',
        mitre_technique: ev.mitre_technique || 'T1098',
        count: 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (ev.event_type === 'listen_added' && ev.severity === 'high') {
      if (upsertAlert(server, {
        rule_id: 'new_listen_port',
        fingerprint: `listen:${server.id}:${ev.dst_port || ''}:${ev.process_name || ''}`,
        severity: 'high',
        title: ev.title,
        description: ev.summary || '',
        pid: ev.pid,
        process_name: ev.process_name,
        mitre_tactic: 'Command and Control',
        mitre_technique: 'T1571',
        count: 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (ev.event_type === 'port_scan' && ev.src_ip) {
      if (upsertAlert(server, {
        rule_id: 'port_scan',
        fingerprint: `pscan:${server.id}:${ev.src_ip}`,
        severity: 'medium',
        title: ev.title || `Сканирование портов с ${ev.src_ip}`,
        description: ev.summary || '',
        src_ip: ev.src_ip,
        mitre_tactic: 'Discovery',
        mitre_technique: 'T1046',
        count: ev.count || 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (ev.event_type === 'user_change') {
      if (upsertAlert(server, {
        rule_id: 'user_privilege_change',
        fingerprint: `uchg:${server.id}:${(ev.summary || '').slice(0, 80)}`,
        severity: 'high',
        title: ev.title || 'Изменение учётных записей',
        description: ev.summary || '',
        username: ev.username,
        process_name: ev.process_name,
        mitre_tactic: 'Persistence',
        mitre_technique: 'T1136',
        count: 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (ev.event_type === 'docker_event' && (ev.summary || '').includes('exec')) {
      if (upsertAlert(server, {
        rule_id: 'docker_exec_alert',
        fingerprint: `dexec:${server.id}:${(ev.title || '').slice(0, 80)}`,
        severity: 'medium',
        title: ev.title || 'Выполнение команды в Docker-контейнере',
        description: ev.summary || '',
        process_name: 'dockerd',
        mitre_tactic: 'Execution',
        mitre_technique: 'T1609',
        count: 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (ev.event_type === 'wp_login_bruteforce' || ev.event_type === 'wp_xmlrpc_abuse') {
      if (upsertAlert(server, {
        rule_id: 'wp_bruteforce',
        fingerprint: `wp_bf:${server.id}:${ev.event_type}:${ev.src_ip || ''}`,
        severity: 'high',
        title: ev.title || 'Атака на WordPress',
        description: ev.summary || '',
        src_ip: ev.src_ip,
        process_name: 'web',
        mitre_tactic: 'Credential Access',
        mitre_technique: 'T1110',
        count: ev.count || 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (ev.event_type === 'wp_php_in_uploads') {
      if (upsertAlert(server, {
        rule_id: 'wp_webshell_upload',
        fingerprint: `wp_sh:${server.id}:${ev.file_path || ev.title}`,
        severity: 'critical',
        title: ev.title || 'Подозрительный PHP-файл в wp-content/uploads',
        description: ev.summary || '',
        mitre_tactic: 'Persistence',
        mitre_technique: 'T1505.003',
        count: 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (['web_rce', 'web_sqli', 'web_traversal', 'web_sensitive_probe', 'web_scanner', 'web_auth_failed', 'web_rate_limited', 'midnight_auth_failed'].includes(ev.event_type)) {
      if (upsertAlert(server, {
        rule_id: ev.event_type === 'midnight_auth_failed' ? 'midnight_bruteforce' : 'web_attack',
        fingerprint: `web:${server.id}:${ev.event_type}:${ev.src_ip || ''}`,
        severity: ev.severity === 'critical' ? 'critical' : (ev.severity === 'high' ? 'high' : 'medium'),
        title: ev.title || 'Веб-атака',
        description: ev.summary || '',
        src_ip: ev.src_ip,
        process_name: ev.process_name || 'web',
        mitre_tactic: ev.mitre_tactic || 'Initial Access',
        mitre_technique: ev.mitre_technique || 'T1190',
        count: ev.count || 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (ev.event_type === 'waf_blocked') {
      if (upsertAlert(server, {
        rule_id: 'waf_attack',
        fingerprint: `waf:${server.id}:${ev.src_ip || 'unknown'}`,
        severity: 'high',
        title: ev.title || 'Срабатывание ModSecurity WAF',
        description: ev.summary || '',
        src_ip: ev.src_ip,
        process_name: 'modsecurity',
        mitre_tactic: 'Initial Access',
        mitre_technique: 'T1190',
        count: ev.count || 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (['xray_reality_probe', 'xray_auth_failed', 'vpn_handshake_invalid', 'rustdesk_auth_failed'].includes(ev.event_type)) {
      if (upsertAlert(server, {
        rule_id: 'vpn_probe_or_bruteforce',
        fingerprint: `vpn:${server.id}:${ev.event_type}:${ev.src_ip || 'local'}`,
        severity: ev.severity === 'high' ? 'high' : 'medium',
        title: ev.title || 'Подозрительная активность на VPN/прокси',
        description: ev.summary || '',
        src_ip: ev.src_ip,
        process_name: ev.process_name || 'vpn',
        mitre_tactic: ev.mitre_tactic || 'Reconnaissance',
        mitre_technique: ev.mitre_technique || 'T1595',
        count: ev.count || 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (ev.event_type === 'ftp_auth_failed') {
      if (upsertAlert(server, {
        rule_id: 'ftp_bruteforce',
        fingerprint: `ftp_bf:${server.id}:${ev.process_name || 'ftp'}:${ev.src_ip || 'local'}`,
        severity: 'high',
        title: ev.title || 'Перебор FTP-аутентификации',
        description: ev.summary || '',
        src_ip: ev.src_ip,
        username: ev.username,
        process_name: ev.process_name || 'ftp',
        mitre_tactic: 'Credential Access',
        mitre_technique: 'T1110',
        count: ev.count || 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (ev.event_type === 'dns_admin_auth_failed' || ev.event_type === 'dns_blocked_burst') {
      if (upsertAlert(server, {
        rule_id: 'dns_security',
        fingerprint: `dns:${server.id}:${ev.event_type}:${ev.src_ip || 'local'}`,
        severity: ev.event_type === 'dns_admin_auth_failed' ? 'high' : 'medium',
        title: ev.title || 'Инцидент безопасности DNS (AdGuard Home)',
        description: ev.summary || '',
        src_ip: ev.src_ip,
        process_name: 'adguard',
        mitre_tactic: ev.mitre_tactic || 'Credential Access',
        mitre_technique: ev.mitre_technique || 'T1110',
        count: ev.count || 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (ev.event_type === 'pam_auth_failed') {
      if (upsertAlert(server, {
        rule_id: 'pam_bruteforce',
        fingerprint: `pam:${server.id}:${ev.src_ip || ev.username || 'local'}`,
        severity: ev.severity === 'high' ? 'high' : 'medium',
        title: ev.title || 'Ошибка PAM-аутентификации',
        description: ev.summary || '',
        src_ip: ev.src_ip,
        username: ev.username,
        process_name: ev.process_name || 'pam',
        mitre_tactic: 'Credential Access',
        mitre_technique: 'T1110',
        count: 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (ev.event_type === 'cron_suspicious') {
      if (upsertAlert(server, {
        rule_id: 'cron_suspicious_exec',
        fingerprint: `cron:${server.id}:${ev.username || 'root'}:${String(ev.cmdline || '').slice(0, 80)}`,
        severity: ev.severity === 'critical' ? 'critical' : 'high',
        title: ev.title || 'Подозрительная задача cron',
        description: ev.summary || '',
        username: ev.username,
        process_name: 'cron',
        mitre_tactic: 'Execution',
        mitre_technique: 'T1053.003',
        count: 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (ev.event_type === 'kernel_oom_kill' || ev.event_type === 'kernel_module_load') {
      if (upsertAlert(server, {
        rule_id: 'kernel_critical',
        fingerprint: `kernel:${server.id}:${ev.event_type}:${ev.process_name || 'kernel'}`,
        severity: 'high',
        title: ev.title || 'Критическое событие ядра Linux',
        description: ev.summary || '',
        process_name: ev.process_name || 'kernel',
        mitre_tactic: ev.mitre_tactic || 'Impact',
        mitre_technique: ev.mitre_technique || 'T1499',
        count: 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (ev.event_type === 'clamav_malware_found') {
      if (upsertAlert(server, {
        rule_id: 'malware_detected',
        fingerprint: `clamav:${server.id}:${ev.file_path || ev.title}`,
        severity: 'critical',
        title: ev.title || 'ClamAV обнаружил вредоносный файл',
        description: ev.summary || '',
        process_name: 'clamav',
        mitre_tactic: 'Execution',
        mitre_technique: 'T1204',
        count: 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (ev.event_type === 'firewall_drop_burst') {
      if (upsertAlert(server, {
        rule_id: 'firewall_flood',
        fingerprint: `fw_burst:${server.id}:${ev.src_ip || 'unknown'}`,
        severity: ev.severity === 'high' ? 'high' : 'medium',
        title: ev.title || 'Всплеск блокировок Firewall',
        description: ev.summary || '',
        src_ip: ev.src_ip,
        mitre_tactic: 'Impact',
        mitre_technique: 'T1498',
        count: ev.count || 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (ev.event_type === 'db_auth_failed') {
      if (upsertAlert(server, {
        rule_id: 'db_bruteforce',
        fingerprint: `db_bf:${server.id}:${ev.process_name || 'db'}:${ev.src_ip || 'local'}`,
        severity: 'high',
        title: ev.title || 'Перебор доступа к БД',
        description: ev.summary || '',
        src_ip: ev.src_ip,
        username: ev.username,
        process_name: ev.process_name,
        mitre_tactic: 'Credential Access',
        mitre_technique: 'T1110',
        count: ev.count || 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (ev.event_type === 'mail_auth_failed') {
      if (upsertAlert(server, {
        rule_id: 'mail_bruteforce',
        fingerprint: `mail_bf:${server.id}:${ev.src_ip || 'local'}`,
        severity: 'medium',
        title: ev.title || 'Перебор почтовой аутентификации',
        description: ev.summary || '',
        src_ip: ev.src_ip,
        username: ev.username,
        process_name: ev.process_name,
        mitre_tactic: 'Credential Access',
        mitre_technique: 'T1110',
        count: ev.count || 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (['drift_ssh_key', 'drift_user_account', 'drift_systemd_unit', 'drift_cron_job'].includes(ev.event_type)) {
      if (upsertAlert(server, {
        rule_id: `drift_${ev.event_type.replace('drift_', '')}`,
        fingerprint: `drift:${server.id}:${ev.event_type}`,
        severity: ev.severity === 'low' ? 'low' : (ev.event_type === 'drift_ssh_key' || ev.event_type === 'drift_user_account' ? 'high' : 'medium'),
        title: ev.title || 'Обнаружен дрейф конфигурации ноды',
        description: ev.summary || '',
        mitre_tactic: ev.mitre_tactic || 'Persistence',
        mitre_technique: ev.mitre_technique || 'T1098',
        count: 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    // Пользовательские правила корреляции
    const customRules = customRulesList || db.prepare('SELECT * FROM plg_sirena_custom_rules WHERE enabled = 1 ORDER BY id ASC').all();
    for (const rule of customRules) {
      if (rule.server_id !== null && rule.server_id !== undefined && Number(rule.server_id) !== Number(server.id)) continue;
      if (rule.category && ev.category !== rule.category) continue;
      if (rule.event_type && ev.event_type !== rule.event_type) continue;
      if (rule.match_text) {
        const needle = rule.match_text.toLowerCase();
        const hay = `${ev.title || ''} ${ev.summary || ''} ${ev.cmdline || ''} ${ev.file_path || ''} ${ev.raw_log || ''}`.toLowerCase();
        if (!hay.includes(needle)) continue;
      }
      const threshold = Math.max(1, Number(rule.threshold || 1));
      const windowSec = Math.max(10, Number(rule.window_sec || 300));
      let matchedCount = Number(ev.count || 1);
      if (threshold > 1) {
        const sinceIso = new Date(Date.now() - windowSec * 1000).toISOString();
        const conds = ['server_id = ?', 'ts >= ?'];
        const qParams = [server.id, sinceIso];
        if (rule.category) { conds.push('category = ?'); qParams.push(rule.category); }
        if (rule.event_type) { conds.push('event_type = ?'); qParams.push(rule.event_type); }
        if (rule.match_text) {
          conds.push("(LOWER(title) LIKE ? OR LOWER(summary) LIKE ? OR LOWER(COALESCE(cmdline, '')) LIKE ? OR LOWER(COALESCE(file_path, '')) LIKE ? OR LOWER(raw_log) LIKE ?)");
          const like = `%${rule.match_text.toLowerCase()}%`;
          qParams.push(like, like, like, like, like);
        }
        const row = db.prepare(`SELECT COALESCE(SUM(count), 0) AS c FROM plg_sirena_events WHERE ${conds.join(' AND ')}`).get(...qParams);
        matchedCount = Number(row?.c || 0);
        if (matchedCount < threshold) continue;
      }
      const nowStamp = nowIso();
      db.prepare('UPDATE plg_sirena_custom_rules SET hit_count = hit_count + 1, last_hit_at = ? WHERE id = ?').run(nowStamp, rule.id);
      const effectiveSettings = rule.notify_tg ? settings : { ...settings, telegram_min_severity: 'off' };
      if (emitAlert({
        rule_id: `custom_${rule.id}`,
        fingerprint: `custom:${rule.id}:${server.id}:${ev.src_ip || ev.username || ev.process_name || 'node'}`,
        severity: VALID_SEVERITIES.has(rule.severity) ? rule.severity : 'medium',
        title: `${rule.name}: ${ev.title || ev.event_type}`,
        description: ev.summary || '',
        src_ip: ev.src_ip,
        username: ev.username,
        pid: ev.pid,
        process_name: ev.process_name,
        mitre_tactic: rule.mitre_tactic || ev.mitre_tactic || null,
        mitre_technique: rule.mitre_technique || ev.mitre_technique || null,
        count: ev.count || 1,
        sample_event_id: insertedId,
      }, effectiveSettings).created) created++;
    }

    return created;
  }

  // Walk existing sources in small batches on their original node, including after a DB update.
  const lookupCursor = new Map();
  const priorSources = db.prepare(`SELECT DISTINCT src_ip FROM plg_sirena_events
    WHERE server_id = ? AND src_ip > ? AND severity IN ('medium','high','critical')
    ORDER BY src_ip LIMIT 128`);
  const saveProfile = db.prepare(`INSERT INTO plg_sirena_sources(server_id,ip,country,asn,provider)
    VALUES(?,?,?,?,?) ON CONFLICT(server_id,ip) DO UPDATE SET
    country=COALESCE(excluded.country,country), asn=COALESCE(excluded.asn,asn),
    provider=COALESCE(excluded.provider,provider)`);
  function storeProfiles(serverId, profiles, allowed) {
    if (!profiles || typeof profiles !== 'object') return;
    for (const ip of allowed) {
      const row = profiles[ip];
      if (!row || typeof row !== 'object') continue;
      const code = typeof row.country === 'string' && /^[A-Z]{2}$/.test(row.country) ? row.country : null;
      const asn = Number.isInteger(row.asn) && row.asn > 0 && row.asn <= 4294967295 ? row.asn : null;
      if (code || asn) saveProfile.run(serverId, ip, code, asn, asn ? sanitizeSingleLine(row.provider || '', 120) : null);
    }
  }

  async function pullNodeEvents(server) {
    return ssh.runExclusive(server.id, async () => {
      const node = db.prepare('SELECT * FROM plg_sirena_nodes WHERE server_id = ?').get(server.id);
      if (!node || !node.installed) return { pulled: 0, alerts_created: 0 };

      const settings = getSettings();
      let payload;
      const cursor = lookupCursor.get(server.id);
      const scan = !cursor?.resume || cursor.resume <= Date.now();
      const batch = !scan ? [] : priorSources.all(server.id, cursor?.ip || '');
      const lookup = new Set(batch.map(row => normalizeEventIp(row.src_ip)).filter(Boolean));
      try {
        const stdout = await runNodeScript(server, {
          SIRENA_MODE: 'pull',
          SIRENA_LOOKUP: [...lookup].join(' '),
          SIRENA_CURSOR: String(node.last_cursor || 0),
          SIRENA_LIMIT: '500',
        }, 45000);
        payload = readAgentReply(stdout, node.last_cursor);
      } catch (err) {
        db.prepare("UPDATE plg_sirena_nodes SET status = 'error', last_error = ? WHERE server_id = ?")
          .run(err instanceof Error ? err.message : String(err), server.id);
        throw err;
      }

      const incoming = payload.events;
      const nextCursor = payload.cursor;
      const statusStr = payload.running ? 'running' : 'stopped';
      const auditdMode = payload.auditd_mode || node.auditd_mode || 'unknown';
      const exclusions = loadEnabledExclusions();
      const customRules = db.prepare('SELECT * FROM plg_sirena_custom_rules WHERE enabled = 1 ORDER BY id ASC').all();
      const samples = new Map();
      const logins = new Set(incoming.filter(e => e.event_type === 'ssh_login').map(e => normalizeEventIp(e.src_ip)));
      const batchFail2banState = new Map();
      for (const ev of incoming) {
        if (ev.event_type === 'fail2ban_ban' || ev.event_type === 'fail2ban_unban') {
          const ip = normalizeEventIp(ev.src_ip);
          if (ip) batchFail2banState.set(ip, ev.event_type === 'fail2ban_ban' ? 'ban' : 'unban');
        }
      }

      let alertsCreated = 0;
      let storedCount = 0;
      transaction(() => {
        const insertStmt = db.prepare(`
          INSERT INTO plg_sirena_events
            (server_id, node_event_id, ts, category, event_type, severity, title, summary, src_ip, dst_ip, src_port, dst_port, username, pid, process_name, cmdline, file_path, mitre_tactic, mitre_technique, count, details_json, raw_log)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `);
        for (const ev of incoming) {
          const cat = VALID_CATEGORIES.has(ev.category) ? ev.category : 'anomaly';
          const sev = VALID_SEVERITIES.has(ev.severity) ? ev.severity : 'info';
          const normTs = normalizeEventTimestamp(ev.ts);
          const normSrcIp = normalizeEventIp(ev.src_ip);
          const normDstIp = normalizeEventIp(ev.dst_ip);
          const normSrcPort = normalizeEventPort(ev.src_port);
          const normDstPort = normalizeEventPort(ev.dst_port);
          const normPid = Number.isInteger(ev.pid) && ev.pid >= 0 ? ev.pid : null;
          const normEv = { ...ev, ts: normTs, category: cat, severity: sev, src_ip: normSrcIp, dst_ip: normDstIp, src_port: normSrcPort, dst_port: normDstPort, pid: normPid };

          if (findMatchingExclusion(exclusions, 'drop_event', server.id, normEv, null)) {
            continue;
          }

          if (normSrcIp) lookup.add(normSrcIp);
          const ins = insertStmt.run(
            server.id,
            Number.isInteger(Number(ev.id)) && Number(ev.id) >= 0 ? Number(ev.id) : 0,
            normTs,
            cat,
            String(ev.event_type || 'generic').slice(0, 64),
            sev,
            String(ev.title || 'Событие').slice(0, 240),
            String(ev.summary || '').slice(0, 600),
            normSrcIp,
            normDstIp,
            normSrcPort,
            normDstPort,
            ev.username ? String(ev.username).slice(0, 64) : null,
            normPid,
            ev.process_name ? String(ev.process_name).slice(0, 120) : null,
            ev.cmdline ? String(ev.cmdline).slice(0, 1000) : null,
            ev.file_path ? String(ev.file_path).slice(0, 300) : null,
            ev.mitre_tactic ? String(ev.mitre_tactic).slice(0, 80) : null,
            ev.mitre_technique ? String(ev.mitre_technique).slice(0, 32) : null,
            clampInt(ev.count, 1, 1000000, 1),
            serializeEventDetails(ev.details),
            String(ev.raw_log || '').slice(0, 2000),
          );
          storedCount++;

          if (!findMatchingExclusion(exclusions, 'suppress_alerts', server.id, normEv, null)) {
            alertsCreated += correlateEvent(server, normEv, ins.lastInsertRowid, settings, exclusions, customRules, batchFail2banState);
            if (cat === 'ssh' && ev.event_type === 'ssh_failed' && normSrcIp && ev.process_name === 'sshd' &&
                Number.isSafeInteger(ev.count) && ev.count > 0 && ev.count <= 1000000 &&
                Date.parse(ev.ts) === Date.parse(normTs) && !exclusions.some(ex => exclusionMatches(ex, server.id, normEv, 'ssh_bruteforce'))) {
              const first = Date.parse(ev.details?.first_ts || ev.ts);
              if (first <= Date.parse(normTs) && first >= Date.now() - 600000 && Date.parse(normTs) <= Date.now()) {
                db.prepare('UPDATE plg_sirena_events SET auto_since = ? WHERE id = ?').run(new Date(first).toISOString(), ins.lastInsertRowid);
                samples.set(normSrcIp, ins.lastInsertRowid);
              }
            }
          }
        }

        db.prepare(`
          UPDATE plg_sirena_nodes
          SET last_cursor = ?, last_sync_at = ?, last_error = NULL, status = ?, auditd_mode = ?
          WHERE server_id = ?
        `).run(nextCursor, nowIso(), statusStr, auditdMode, server.id);

        storeProfiles(server.id, payload.profiles, lookup);
        refreshNodeCounters(server.id);
      });
      if (scan) {
        lookupCursor.set(server.id, batch.length === 128 ? { ip: batch.at(-1).src_ip } : { resume: Date.now() + 3600000 });
      }

      // A full page may have additional login records waiting behind it.
      if (!payload.partial && incoming.length < 500 && payload.running) {
        try {
          await runAutomation(server, samples, logins);
        } catch (err) {
          logEvent('warn', 'Сирена · ошибка автоматизации: ' + sanitizeSingleLine(err?.message, 200), server.id);
        }
      }
      if (storedCount > 0 || alertsCreated > 0) {
        notifyLive();
      }
      return { pulled: storedCount, alerts_created: alertsCreated };
    });
  }

  function runRetentionCleanup() {
    const settings = getSettings();
    const cutoff = new Date(Date.now() - settings.retention_days * 86400 * 1000).toISOString();
    // Срок и лимит относятся только к закрытым инцидентам.
    const closedPlaceholders = CLOSED_ALERT_STATUSES.map(() => '?').join(',');
    db.prepare(`DELETE FROM plg_sirena_alerts WHERE status IN (${closedPlaceholders}) AND last_seen_at < ?`).run(...CLOSED_ALERT_STATUSES, cutoff);
    db.prepare(`
      DELETE FROM plg_sirena_alerts WHERE id IN (
        SELECT id FROM (
          SELECT id, ROW_NUMBER() OVER (PARTITION BY server_id ORDER BY last_seen_at DESC, id DESC) AS position
          FROM plg_sirena_alerts WHERE status IN (${closedPlaceholders})
        ) WHERE position > ?
      )
    `).run(...CLOSED_ALERT_STATUSES, MAX_ALERTS_PER_SERVER);
    // События удаляем после чистки инцидентов: связанные с активными инцидентами события
    // и их sample-события не трогаем, пока инцидент не закрыт.
    const eligible = `id NOT IN (SELECT ae.event_id FROM plg_sirena_alert_events ae JOIN plg_sirena_alerts a ON a.id=ae.alert_id WHERE a.status NOT IN (${closedPlaceholders}) UNION SELECT sample_event_id FROM plg_sirena_alerts WHERE sample_event_id IS NOT NULL AND status NOT IN (${closedPlaceholders}))`;
    db.prepare(`DELETE FROM plg_sirena_events WHERE ts < ? AND ${eligible}`).run(cutoff, ...CLOSED_ALERT_STATUSES, ...CLOSED_ALERT_STATUSES);
    const totalRow = db.prepare('SELECT COUNT(*) AS c FROM plg_sirena_events').get();
    const total = Number(totalRow?.c || 0);
    if (total > settings.max_events) {
      const excess = total - settings.max_events;
      db.prepare(`DELETE FROM plg_sirena_events WHERE id IN (SELECT id FROM plg_sirena_events WHERE ${eligible} ORDER BY id ASC LIMIT ?)`).run(...CLOSED_ALERT_STATUSES, ...CLOSED_ALERT_STATUSES, excess);
    }
    db.prepare('DELETE FROM plg_sirena_alert_events WHERE event_id NOT IN (SELECT id FROM plg_sirena_events) OR alert_id NOT IN (SELECT id FROM plg_sirena_alerts)').run();
    db.prepare('DELETE FROM plg_sirena_responses WHERE alert_id NOT IN (SELECT id FROM plg_sirena_alerts)').run();
    db.prepare('DELETE FROM plg_sirena_alert_notes WHERE alert_id NOT IN (SELECT id FROM plg_sirena_alerts)').run();
    db.exec(`DELETE FROM plg_sirena_sources WHERE NOT EXISTS (SELECT 1 FROM plg_sirena_events e
      WHERE e.server_id = plg_sirena_sources.server_id AND e.src_ip = plg_sirena_sources.ip)`);
    db.prepare('DELETE FROM plg_sirena_transitions WHERE ts < ?').run(cutoff);
    db.prepare('DELETE FROM plg_sirena_audit_history WHERE checked_at < ?').run(cutoff);
    db.prepare('DELETE FROM plg_sirena_decisions WHERE ts < ?').run(cutoff);
    db.prepare('DELETE FROM plg_sirena_block_history WHERE ts < ?').run(cutoff);
    db.prepare('DELETE FROM plg_sirena_audit_actions WHERE created_at < ?').run(cutoff);
    const auditTotal = Number(db.prepare('SELECT COUNT(*) AS c FROM plg_sirena_audit_actions').get()?.c || 0);
    if (auditTotal > MAX_AUDIT_ACTIONS) {
      db.prepare(`
        DELETE FROM plg_sirena_audit_actions WHERE id IN (
          SELECT id FROM plg_sirena_audit_actions ORDER BY id ASC LIMIT ?
        )
      `).run(auditTotal - MAX_AUDIT_ACTIONS);
    }
    for (const n of db.prepare('SELECT server_id FROM plg_sirena_nodes WHERE installed = 1').all()) {
      refreshNodeCounters(n.server_id);
    }
  }

  async function expireOldBlocks() {
    const expired = db.prepare("SELECT * FROM plg_sirena_blocks WHERE active = 1 AND expires_at IS NOT NULL AND expires_at <= ?").all(nowIso());
    for (const blk of expired) {
      const server = db.prepare('SELECT * FROM servers WHERE id = ?').get(blk.server_id);
      if (server && !server.remote_panel_id) {
        try {
          await ssh.runExclusive(server.id, async () => {
            if (!db.prepare('SELECT 1 FROM plg_sirena_blocks WHERE id = ? AND active = 1 AND expires_at = ?').get(blk.id, blk.expires_at)) return;
            await releaseBlock(server, blk, 'system', 'Истекла');
          });
        } catch {
          // Retry on the next poll.
        }
      } else {
        db.prepare('UPDATE plg_sirena_blocks SET active = 0 WHERE id = ?').run(blk.id);
      }
    }
  }

  // Host IDs and server IDs are separate namespaces. Never feed Windows host IDs into Linux response handlers.
  function recentTransitions(target) {
    return db.prepare('SELECT ts,warning,title FROM plg_sirena_transitions WHERE target=? ORDER BY id DESC LIMIT 10').all(target);
  }

  function windowsFleet(now = Date.now(), details = false) {
    if (!ctx.agent?.windowsHosts) return [];
    const policies = new Map(db.prepare('SELECT * FROM plg_sirena_windows_policy').all().map(row => [row.host_id,row]));
    return ctx.agent.windowsHosts().map(host => {
      const policy = policies.get(host.id);
      const threshold = policy?.threshold ?? 10;
      const expectedRdp = !!policy?.expected_rdp;
      const m = host.sirena;
      const fresh = m?.enabled === true && m.windowMinutes === 15 && Number.isSafeInteger(m.sampledAt)
        && m.sampledAt <= now + 60000 && m.sampledAt >= now - 240000;
      const status = !host.enabled ? 'off' : !host.online ? 'offline' : !m?.enabled ? 'pending' : !fresh ? 'stale' : 'active';
      const checks = [];
      if (status === 'active') {
        const flag = (key,title,problem,fix) => {
          const value = m[key];
          checks.push({key,title,value:typeof value === 'boolean' ? value : null,
            level:typeof value !== 'boolean' ? 'unknown' : value === problem ? (key === 'rdp' ? 'warn' : 'high') : 'ok',fix});
        };
        flag('defender','Защита Defender в реальном времени',false,'Проверьте антивирус и политику защиты в реальном времени.');
        flag('firewall','Брандмауэр Windows',false,'Проверьте защиту всех сетевых профилей.');
        flag('rdp','Удалённый рабочий стол',true,'Если RDP необходим, ограничьте доступ доверенными адресами.');
        if (expectedRdp && m.rdp === true) checks.at(-1).level = 'ok';
        for (const [key,title,limit,fix] of [
          ['threats','Обнаружения Defender',1,'Проверьте журнал защиты Defender и результат обработки угроз.'],
          ['failedLogons','Неудачные входы',threshold,'Изучите события 4625 в журнале «Безопасность». Проверьте источники входов.'],
        ]) {
          const count = Number.isInteger(m[key]) && m[key] >= 0 && m[key] <= 1000 ? m[key] : null;
          checks.push({key,title,value:count,level:count === null ? 'unknown' : count >= limit ? 'high' : 'ok',fix});
        }
        if ('response' in m || 'signatureAgeDays' in m) {
          flag('tamperProtection','Защита Defender от изменений',false,'Проверьте политику защиты от изменений.');
          flag('uac','Контроль учётных записей',false,'Проверьте настройки UAC.');
          flag('secureBoot','Безопасная загрузка',false,'Проверьте совместимость оборудования и параметры UEFI.');
          if (m.rdp !== false) flag('nla','Проверка подлинности на уровне сети',false,'Проверьте политику NLA для RDP.');
          else checks.push({key:'nla',title:'NLA при отключённом RDP',level:'ok',value:'Не требуется'});
          for (const [key,title,limit,fix,days] of [
            ['signatureAgeDays','Возраст сигнатур, дней',3,'Обновите сигнатуры Defender.',true],
            ['lastQuickScanDays','После быстрой проверки, дней',8,'Запустите быструю проверку.',true],
            ['lastFullScanDays','После полной проверки, дней',31,'Согласуйте полную проверку в период низкой нагрузки.',true],
            ['lockouts','Блокировки учётных записей',1,'Проверьте события 4740 за 15 минут.',false],
            ['logClears','Очистки журнала безопасности',1,'Проверьте события 1102 за 15 минут и учётную запись инициатора.',false],
          ]) {
            const value = Number.isSafeInteger(m[key]) && m[key] >= 0 ? m[key] : null;
            checks.push({key,title,value,level:value === null ? 'unknown' : value < limit ? 'ok' : days ? 'warn' : 'high',fix});
          }
        }
      }
      return {response:m?.response === true && !!ctx.agent.enqueueWindows,
        auditAvailable:typeof m?.response === 'boolean' && !!ctx.agent.enqueueWindows,
        ...(details ? {history:recentTransitions('win/'+host.id),jobs:ctx.agent.windowsJobs?.(host.id)?.slice(0,10) || []} : {}),
        id:host.id,name:host.name,hostname:host.hostname,supported:!!m,enabled:host.enabled,lastSeen:host.lastSeen,
        sampledAt:status === 'active' ? new Date(m.sampledAt).toISOString() : null,
        status,threshold,expectedRdp,checks};
    });
  }

  // Write transitions, never one alert per poll. Unknown data cannot close a finding.
  function monitorFleet(now) {
    const current = new Map();
    const add = (key,title,state) => current.set(key,{title,state});
    for (const host of windowsFleet(now)) {
      if (!host.enabled) continue;
      const prefix = 'win/' + host.id + '/';
      const label = 'Windows · ' + sanitizeSingleLine(host.name,80) + ' · ';
      add(prefix+'connection',label+'связь с агентом',host.status !== 'active');
      for (const key of ['defender','firewall','rdp','threats','failedLogons','tamperProtection','uac','secureBoot','nla',
        'signatureAgeDays','lastQuickScanDays','lastFullScanDays','lockouts','logClears']) {
        const check = host.checks.find(c => c.key === key);
        add(prefix+key,label+(check?.title || key),!check || check.level === 'unknown' ? null : check.level !== 'ok');
      }
    }
    const grace = Math.max(90, 3 * getSettings().poll_interval_sec) * 1000;
    for (const node of getNodesList()) {
      if (!node.installed) continue;
      const synced = Date.parse(node.last_sync_at);
      add('linux/'+node.server_id+'/collector','Linux · '+sanitizeSingleLine(node.name,80)+' · состояние коллектора',
        node.status !== 'running' || !!node.last_error || !Number.isFinite(synced) || now - synced > grace);
    }
    const saved = new Set(db.prepare('SELECT issue FROM plg_sirena_health').all().map(r => r.issue));
    for (const [key,{state,title}] of current) {
      if (state === null || state === saved.has(key)) continue;
      if (state) db.prepare('INSERT INTO plg_sirena_health(issue) VALUES (?)').run(key);
      else db.prepare('DELETE FROM plg_sirena_health WHERE issue=?').run(key);
      db.prepare('INSERT INTO plg_sirena_transitions(target,ts,warning,title) VALUES(?,?,?,?)')
        .run(key.split('/').slice(0,2).join('/'),new Date(now).toISOString(),Number(state),title);
      logEvent(state ? 'warn' : 'info', (state ? 'Сирена · предупреждение · ' : 'Сирена · восстановлено · ') + title);
    }
    for (const key of saved) if (!current.has(key)) db.prepare('DELETE FROM plg_sirena_health WHERE issue=?').run(key);
  }

  function responseApproval(req) {
    requireAdmin(req);
    if (!req.secure || req.apiKey) throw new HttpError(403,'Требуется сеанс администратора по HTTPS');
    if (migration.isBackgroundPaused()) throw new HttpError(409,'Панель переносится');
    if (req.body?.confirm !== true || !['action','confirm'].every(k => Object.hasOwn(req.body,k)) ||
        Object.keys(req.body).length !== 2) throw new HttpError(400,'Подтвердите выбранное действие');
  }

  router.post('/windows/:id/response', asyncHandler(async (req,res) => {
    responseApproval(req);
    const id = parseId(req.params.id);
    const action = req.body.action;
    if (!['audit','signatures','quick','full'].includes(action)) throw new HttpError(400,'Неизвестная операция');
    const host = windowsFleet().find(h => h.id === id);
    if (!host || !(action === 'audit' ? host.auditAvailable : host.response) || host.status !== 'active' || !ctx.agent?.enqueueWindows) {
      throw new HttpError(409,'Проверьте разрешение на реагирование и свежесть данных Windows');
    }
    const job = await ctx.agent.enqueueWindows(id,action);
    logEvent('info','Сирена · Windows №'+id+' · '+action+' · '+operatorActor(req));
    res.json({ok:true,job});
  }));

  router.post('/nodes/:id/protect', asyncHandler(async (req,res) => {
    responseApproval(req);
    if (req.body.action !== 'protect') throw new HttpError(400,'Неизвестная операция');
    const server = loadLocalServer(parseId(req.params.id));
    try {
      await ssh.runExclusive(server.id, async () => {
        if (!db.prepare('SELECT installed FROM plg_sirena_nodes WHERE server_id=?').get(server.id)?.installed) {
          throw new HttpError(409,'Коллектор не установлен');
        }
        const reply = await runNodeScript(server,{SIRENA_MODE:'protect'},30000);
        if (reply.trim() !== 'protected') throw new HttpError(502,'Проверьте версию исполнителя и владельца файлов');
      });
    } catch (err) {
      logEvent('warn','Сирена · не удалось ограничить права файлов · '+operatorActor(req),server.id);
      throw err;
    }
    logEvent('info','Сирена · доступ к данным ограничен владельцем · '+operatorActor(req),server.id);
    res.json({ok:true});
  }));

  router.put('/windows/:id', asyncHandler(async (req,res) => {
    requireAdmin(req);
    if (!req.secure || req.apiKey) throw new HttpError(403,'Требуется сеанс администратора по HTTPS');
    if (!ctx.agent?.setWindowsEnabled || !ctx.agent.windowsHosts) throw new HttpError(409,'Обновите панель для управления Windows');
    const id = parseId(req.params.id);
    const {enabled,threshold,expectedRdp} = req.body || {};
    if (typeof enabled !== 'boolean' || typeof expectedRdp !== 'boolean' || !Number.isInteger(threshold) ||
        threshold < 1 || threshold > 1000) throw new HttpError(400,'Укажите порог от 1 до 1000 и параметры защиты');
    if (!ctx.agent.windowsHosts().some(h => h.id === id)) throw new HttpError(404,'Хост Windows не найден');
    ctx.agent.setWindowsEnabled(id,enabled);
    db.prepare(`INSERT INTO plg_sirena_windows_policy(host_id,threshold,expected_rdp) VALUES(?,?,?)
      ON CONFLICT(host_id) DO UPDATE SET threshold=excluded.threshold,expected_rdp=excluded.expected_rdp`)
      .run(id,threshold,Number(expectedRdp));
    logEvent('info', 'Сирена · Windows №'+id+' · '+(enabled ? 'мониторинг включён' : 'мониторинг отключён')+' · '+operatorActor(req));
    notifyLive();
    res.json({ok:true});
  }));

  function getNodesList() {
    const servers = db.prepare('SELECT id, name, host, status AS server_status FROM servers WHERE remote_panel_id IS NULL ORDER BY id ASC').all();
    const staleMs = Math.max(90, 3 * getSettings().poll_interval_sec) * 1000;
    const states = new Map(
      db.prepare('SELECT * FROM plg_sirena_nodes').all().map((r) => [r.server_id, r])
    );
    const blockCounts = new Map(
      db.prepare('SELECT server_id, COUNT(*) AS c FROM plg_sirena_blocks WHERE active = 1 GROUP BY server_id').all().map((r) => [r.server_id, Number(r.c || 0)])
    );
    return servers.map((s) => {
      const st = states.get(s.id);
      return {
        server_id: s.id,
        name: s.name,
        host: s.host,
        server_status: s.server_status,
        sync_stale: !!st?.installed && (!Number.isFinite(Date.parse(st.last_sync_at)) || Date.now() - Date.parse(st.last_sync_at) > staleMs),
        installed: Boolean(st?.installed),
        status: st?.installed ? (st.status || 'stopped') : 'not_installed',
        agent_version: st?.agent_version || '',
        auditd_mode: st?.auditd_mode || 'unknown',
        firewall_backend: st?.firewall_backend || 'none',
        modules: normalizeModules(parseJsonSafe(st?.modules_json || '{}', DEFAULT_MODULES)),
        last_sync_at: st?.last_sync_at || null,
        last_error: st?.last_error || null,
        installed_at: st?.installed_at || null,
        events_total: Number(st?.events_total || 0),
        open_alerts: Number(st?.open_alerts || 0),
        active_blocks: blockCounts.get(s.id) || 0,
      };
    });
  }

  const dayMs = 86400000;
  const reportTypes = ['daily', 'weekly'];
  const readSchedules = db.prepare('SELECT * FROM plg_sirena_reports ORDER BY kind');
  function securitySnapshot(now) {
    const { poll_interval_sec, retention_days } = getSettings();
    const staleSeconds = Math.max(90, 3 * poll_interval_sec);
    const audits = new Map(db.prepare('SELECT * FROM plg_sirena_node_hygiene').all().map(row => [row.server_id, row]));
    const active = new Map(db.prepare(`SELECT server_id, COUNT(*) AS incidents,
      SUM(CASE WHEN severity='critical' THEN 1 ELSE 0 END) AS critical
      FROM plg_sirena_alerts WHERE status NOT IN (?,?,?) GROUP BY server_id`)
      .all(...CLOSED_ALERT_STATUSES).map(row => [row.server_id, row]));
    const nodes = getNodesList().map(n => {
      const audit = audits.get(n.server_id);
      const sync = Date.parse(n.last_sync_at);
      const agent = !n.installed ? 'missing' : n.status === 'error' || n.last_error ? 'error'
        : n.status !== 'running' ? 'stopped' : !Number.isFinite(sync) || sync > now || now - sync > staleSeconds * 1000 ? 'stale' : 'running';
      const checked = Date.parse(audit?.checked_at);
      const checks = parseJsonSafe(audit?.checks_json, []);
      const known = Number.isFinite(checked) && checked <= now && audit.max_score > 0 &&
        Array.isArray(checks) && checks.length > 0 && checks.every(c => c && typeof c.title === 'string');
      const score = known ? clampInt(audit.score * 100 / audit.max_score, 0, 100, 0) : null;
      const risk = active.get(n.server_id);
      return {
        ...n, agent, incidents: risk?.incidents || 0, critical: risk?.critical || 0,
        score, audit_stale: known && now - checked > 7 * dayMs, checked_at: audit?.checked_at || null,
        findings: known ? checks.filter(c => c && c.status !== 'pass').sort((a,b) => b.weight - a.weight)
          .slice(0, 3).map(c => sanitizeSingleLine(c.detail || c.title, 120)) : [],
      };
    });
    nodes.sort((a,b) => b.critical - a.critical || Number(a.agent === 'running') - Number(b.agent === 'running')
      || b.incidents - a.incidents || (a.score ?? -1) - (b.score ?? -1) || a.server_id - b.server_id);
    return {
      nodes, staleSeconds, retention_days,
      healthy: nodes.filter(n => n.agent === 'running').length,
      fresh: nodes.filter(n => n.score !== null && !n.audit_stale).length,
      incidents: nodes.reduce((sum,n) => sum + n.incidents, 0),
      critical: nodes.reduce((sum,n) => sum + n.critical, 0),
    };
  }

  function securityReport(kind, now, snapshot) {
    const weekly = kind === 'weekly';
    const date = new Date(now);
    const midnight = Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate());
    const end = midnight - (weekly ? (date.getUTCDay() + 6) % 7 : 0) * dayMs;
    const start = end - (weekly ? 7 : 1) * dayMs;
    const iso = ms => new Date(ms).toISOString();
    const range = [iso(start), iso(end)];
    const events = db.prepare(`SELECT COALESCE(SUM(count),0) AS hits, COUNT(DISTINCT server_id) AS nodes
      FROM plg_sirena_events WHERE ts >= ? AND ts < ?`).get(...range);
    const incidents = db.prepare(`SELECT COUNT(*) AS total, COUNT(*) FILTER(WHERE severity='critical') AS critical
      FROM plg_sirena_alerts WHERE first_seen_at >= ? AND first_seen_at < ?`).get(...range);
    const blocks = db.prepare(`SELECT COUNT(*) AS total FROM plg_sirena_block_history
      WHERE ts >= ? AND ts < ? AND action = 'Заблокирован'`).get(...range).total;
    const period = iso(start).slice(0,10) + (weekly ? ' — ' + iso(end - 1).slice(0,10) : '');
    const lines = [
      'Сирена · ' + (weekly ? 'Отчёт за неделю' : 'Сводка за сутки'),
      period + ' UTC', '',
      `Событий — ${events.hits} · нод с событиями — ${events.nodes}`,
      `Новых инцидентов — ${incidents.total}, из них критических — ${incidents.critical}`,
      `Новых блокировок — ${blocks}`, '',
      'Состояние на момент формирования',
      `Агенты на связи — ${snapshot.healthy} из ${snapshot.nodes.length}`,
      `Свежие проверки — ${snapshot.fresh} из ${snapshot.nodes.length}`,
      `Незакрытые инциденты — ${snapshot.incidents}, критические — ${snapshot.critical}`,
    ];
    const issues = snapshot.nodes.filter(n => n.agent !== 'running' || n.incidents || n.score === null || n.score < 80 || n.audit_stale);
    if (issues.length) lines.push('', 'Требуют внимания · ' + issues.length);
    for (const n of issues.slice(0, 8)) {
      const status = { running: 'на связи', missing: 'нет агента', stale: 'нет синхронизации', stopped: 'остановлен', error: 'ошибка' };
      const audit = n.score == null ? 'нет проверки' : n.audit_stale ? 'проверка устарела' : n.score + '/100';
      lines.push(`• ${sanitizeSingleLine(n.name, 60) || '#' + n.server_id} · ${status[n.agent]} · ${audit} · инцидентов ${n.incidents}`);
    }
    if (issues.length > 8) lines.push(`Ещё нод — ${issues.length - 8}`);
    if (now - start > snapshot.retention_days * dayMs) lines.push('Срок хранения короче отчётного периода. Данные могут быть неполными.');
    return { period, text: lines.join('\n'), events: events.hits, incidents: incidents.total, blocks };
  }

  async function sendScheduledReports(now) {
    const date = new Date(now);
    for (const kind of reportTypes) {
      if (migration.isBackgroundPaused()) return;
      const r = readSchedules.all().find(item => item.kind === kind);
      if (!r.enabled || date.getUTCHours() < r.hour || (kind === 'weekly' && date.getUTCDay() !== 1)) continue;
      const slot = date.toISOString().slice(0,10);
      if (r.slot === slot && (r.sent_at || r.attempts >= 3 || now - Date.parse(r.tried_at) < 3600000)) continue;
      const text = securityReport(kind, now, securitySnapshot(now)).text;
      const stamp = new Date(now).toISOString();
      // Persist the attempt before awaiting Telegram so a restart cannot repeat it on the next poll.
      const claim = db.prepare(`UPDATE plg_sirena_reports SET attempts=CASE WHEN slot=? THEN attempts+1 ELSE 1 END,
        slot=?, tried_at=?, sent_at=NULL WHERE kind=? AND enabled=1 AND tried_at IS ? AND sent_at IS ?`)
        .run(slot, slot, stamp, kind, r.tried_at, r.sent_at);
      if (!claim.changes) continue;
      let sent = false;
      try { sent = await telegram.notify(text) === true; } catch { /* Retry later without storing credentials or transport errors. */ }
      if (sent) db.prepare('UPDATE plg_sirena_reports SET sent_at=? WHERE kind=? AND tried_at=?').run(nowIso(), kind, stamp);
      recordAuditAction(null, 'sirena', sent ? 'report_sent' : 'report_failed',
        `${kind === 'daily' ? 'Сводка за сутки' : 'Отчёт за неделю'} · Telegram · ${sent ? 'отправлено' : 'нет подтверждения'}`);
    }
  }

  function auditOverview(snapshot, since, until, node) {
    const policies = new Map(db.prepare('SELECT * FROM plg_sirena_audit_policy').all().map(p => [p.server_id, p]));
    const checks = new Map(db.prepare('SELECT server_id, checks_json FROM plg_sirena_node_hygiene').all()
      .map(h => [h.server_id, parseJsonSafe(h.checks_json, [])]));
    const history = db.prepare(`SELECT score, checked_at, delta, changes_json, source, delivery
      FROM plg_sirena_audit_history WHERE server_id=? ORDER BY id DESC LIMIT 20`);
    const recommendations = [];
    for (const n of snapshot.nodes) {
      n.audit_policy = policies.get(n.server_id) || { hours: 0, drop_points: 0 };
      n.history = history.all(n.server_id).map(({ changes_json, ...row }) =>
        ({ ...row, changes: parseJsonSafe(changes_json, []) }));
      const add = (priority, title, fix) => recommendations.push({ server_id: n.server_id, priority, title, fix });
      if (n.agent !== 'running') add(1, 'Нет актуальной телеметрии', n.installed ? 'Проверьте агент и синхронизацию' : 'Проверьте необходимость установки агента');
      if (n.audit_policy.error) add(1, 'Сбой аудита по расписанию', 'Проверьте подключение и повторите аудит вручную');
      if (n.score === null || n.audit_stale) add(2, n.score === null ? 'Нет проверки' : 'Проверка устарела', 'Запустите аудит конфигурации');
      else for (const c of checks.get(n.server_id) || []) {
        if (c.status === 'pass') continue;
        add(c.status === 'fail' ? 1 : c.weight >= 15 ? 2 : 3, sanitizeSingleLine(c.title, 120),
          sanitizeSingleLine(c.fix || c.detail || 'Проверьте настройки', 260));
      }
    }
    recommendations.sort((a,b) => a.priority - b.priority);
    const changes = db.prepare(`SELECT * FROM (
      SELECT server_id, checked_at AS ts, changes_json, NULL AS event_id, NULL AS title, NULL AS event_type
      FROM plg_sirena_audit_history WHERE changes_json <> '[]' AND checked_at BETWEEN ? AND ?
        AND (? IS NULL OR server_id=?)
      UNION ALL
      SELECT server_id, ts, details_json, id, title, event_type FROM plg_sirena_events
      WHERE event_type IN ('drift_ssh_key','drift_user_account') AND ts BETWEEN ? AND ?
        AND (? IS NULL OR server_id=?)
    ) ORDER BY ts DESC LIMIT 50`).all(since,until,node,node,since,until,node,node)
      .map(({ changes_json, ...row }) => {
        if (!row.event_id) return { ...row, changes: parseJsonSafe(changes_json, []) };
        const details = parseJsonSafe(changes_json, {});
        const changes = [];
        for (const [field,label] of [['added','Добавлено'],['removed','Удалено']]) {
          if (!Array.isArray(details[field])) continue;
          for (const value of details[field].slice(0, 20)) {
            const match = row.event_type === 'drift_ssh_key'
              ? String(value).match(/^(\/(?:root|home\/[^/\s]+)\/\.ssh\/authorized_keys:[a-f0-9]{16}) /)
              : String(value).match(/^([a-z0-9_.@$-]{1,64}) /i);
            if (match) changes.push(label + ' · ' + match[1]);
          }
        }
        return { ...row, changes };
      });
    return { recommendations, changes };
  }

  router.put('/security/audit', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const { server_id, hours, drop_points } = req.body || {};
    if (!Number.isSafeInteger(server_id) || ![0,6,12,24,168].includes(hours) || ![0,1,5,10,20].includes(drop_points)) {
      throw new HttpError(400, 'Проверьте ноду, период аудита и порог уведомления');
    }
    const server = loadLocalServer(server_id);
    if ((hours || drop_points) && !db.prepare('SELECT 1 FROM plg_sirena_nodes WHERE server_id=? AND installed=1').get(server_id)) {
      throw new HttpError(400, 'Сначала установите агента Сирены');
    }
    const next = hours ? new Date(Date.now() + hours * 3600000).toISOString() : null;
    db.prepare(`INSERT INTO plg_sirena_audit_policy(server_id,hours,drop_points,next_at) VALUES(?,?,?,?)
      ON CONFLICT(server_id) DO UPDATE SET hours=excluded.hours,drop_points=excluded.drop_points,
        next_at=CASE WHEN hours=excluded.hours THEN next_at ELSE excluded.next_at END,
        error=CASE WHEN excluded.hours=0 THEN 0 ELSE error END`).run(server_id,hours,drop_points,next);
    recordAuditAction(null, operatorActor(req), 'audit_schedule', `${server.name} · аудит через ${hours} ч · порог Telegram ${drop_points}`);
    res.json({ ok: true });
  }));

  async function runScheduledAudit() {
    if (migration.isBackgroundPaused()) return;
    // At most one node per poll so slow SSH cannot hold up the whole fleet.
    const due = db.prepare(`SELECT p.server_id, p.hours, p.next_at FROM plg_sirena_audit_policy p
      JOIN servers s ON s.id=p.server_id JOIN plg_sirena_nodes n ON n.server_id=p.server_id
      WHERE n.installed=1 AND s.remote_panel_id IS NULL AND p.hours>0 AND p.next_at<=?
      ORDER BY p.next_at, p.server_id LIMIT 1`).get(nowIso());
    if (!due) return;
    const server = loadLocalServer(due.server_id);
    const next = new Date(Date.now() + due.hours * 3600000).toISOString();
    try {
      await scanNodeHygiene(server, { due: due.next_at, next, hours: due.hours });
    } catch {
      const retry = new Date(Date.now() + 3600000).toISOString();
      db.prepare('UPDATE plg_sirena_audit_policy SET error=1,next_at=? WHERE server_id=? AND next_at=?')
        .run(retry,server.id,next);
      logEvent('warn', 'Сирена · сбой аудита по расписанию', server.id);
    }
  }

  router.get('/security', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const kind = req.query.kind ?? 'daily';
    if (!reportTypes.includes(kind)) throw new HttpError(400, 'Неизвестный период');
    const now = Date.now();
    const snapshot = securitySnapshot(now);
    const node = req.query.node ? parseId(req.query.node) : null;
    const since = new Date(now - (kind === 'weekly' ? 7 : 1) * dayMs).toISOString();
    const until = new Date(now).toISOString();
    const timeline = db.prepare(`SELECT * FROM (
      SELECT a.id, a.server_id, a.title, a.severity, a.status, a.first_seen_at AS ts, 'created' AS action, '' AS detail
      FROM plg_sirena_alerts a WHERE a.first_seen_at BETWEEN ? AND ? AND (? IS NULL OR a.server_id = ?)
      UNION ALL
      SELECT a.id, a.server_id, a.title, a.severity, a.status, x.created_at, x.action, x.detail
      FROM plg_sirena_audit_actions x JOIN plg_sirena_alerts a ON a.id=x.alert_id
      WHERE x.created_at BETWEEN ? AND ? AND x.action <> 'case_created' AND (? IS NULL OR a.server_id = ?)
    ) ORDER BY ts DESC, id DESC LIMIT 50`).all(since, until, node, node, since, until, node, node);
    const reports = Object.fromEntries(reportTypes.map(type => [type, securityReport(type, now, snapshot)]));
    const audit = auditOverview(snapshot, since, until, node);
    res.json({ ...snapshot, ...audit, timeline, reports, schedules: readSchedules.all() });
  }));

  router.put('/security/reports', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const { kind, enabled, hour } = req.body || {};
    if (!reportTypes.includes(kind) || typeof enabled !== 'boolean' || !Number.isInteger(hour) || hour < 0 || hour > 23) {
      throw new HttpError(400, 'Проверьте тип отчёта, режим и час UTC');
    }
    db.prepare('UPDATE plg_sirena_reports SET enabled=?, hour=? WHERE kind=?').run(Number(enabled), hour, kind);
    recordAuditAction(null, operatorActor(req), 'report_schedule',
      `${kind === 'daily' ? 'Сводка за сутки' : 'Отчёт за неделю'} · Telegram · ${enabled ? hour + ' ч UTC' : 'отключено'}`);
    res.json({ schedules: readSchedules.all() });
  }));

  function parseAnalyticsDays(raw) {
    const days = raw === undefined ? 7 : Number(raw);
    if (!ANALYTICS_ALLOWED_DAYS.has(days)) {
      throw new HttpError(400, 'Параметр days должен быть одним из: 1, 7, 30');
    }
    return days;
  }

  function analyticsStartDate(days) {
    const now = new Date();
    const start = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
    start.setUTCDate(start.getUTCDate() - days + 1);
    return start;
  }

  function threatAnalytics(start, end) {
    // All charts use the same population. Counts include repetitions compressed by the agent.
    const scope = "e.ts >= ? AND e.ts < ? AND e.severity IN ('medium','high','critical') AND e.src_ip IS NOT NULL AND e.src_ip <> ''";
    const heat = Array.from({ length: 7 }, () => Array(24).fill(0));
    const slots = db.prepare(`SELECT (CAST(strftime('%w', e.ts) AS INTEGER) + 6) % 7 AS weekday,
      CAST(substr(e.ts, 12, 2) AS INTEGER) AS hour, SUM(e.count) AS hits
      FROM plg_sirena_events e WHERE ${scope} GROUP BY weekday, hour`).all(start, end);
    for (const slot of slots) {
      if (heat[slot.weekday] && slot.hour >= 0 && slot.hour < 24) heat[slot.weekday][slot.hour] = slot.hits;
    }
    const nodes = db.prepare(`SELECT e.server_id, s.name, SUM(e.count) AS hits, COUNT(DISTINCT e.src_ip) AS sources
      FROM plg_sirena_events e LEFT JOIN servers s ON s.id = e.server_id
      WHERE ${scope} GROUP BY e.server_id ORDER BY hits DESC, e.server_id LIMIT 10`).all(start, end);

    const countries = new Map(), networks = new Map(), sources = [];
    let total = 0, located = 0, identified = 0, unique = 0;
    const rank = (a, b) => b.score - a.score || b.hits - a.hits || a.ip.localeCompare(b.ip);
    function addTop(list, row, limit) {
      if (list.length >= limit && rank(row, list.at(-1)) >= 0) return;
      list.push(row);
      list.sort(rank);
      if (list.length > limit) list.pop();
    }
    const rows = db.prepare(`
      WITH per_node AS (
        SELECT e.src_ip AS ip, e.server_id, SUM(e.count) AS hits,
          MAX(CASE e.severity WHEN 'critical' THEN 50 WHEN 'high' THEN 35 ELSE 15 END) AS severity,
          MAX(e.ts) AS last_seen
        FROM plg_sirena_events e WHERE ${scope} GROUP BY e.src_ip, e.server_id
      )
      SELECT n.*, COALESCE(p.country,b.country) AS country, p.asn, p.provider
      FROM per_node n
      LEFT JOIN plg_sirena_sources p ON p.server_id = n.server_id AND p.ip = n.ip
      LEFT JOIN plg_sirena_blocks b ON b.server_id = n.server_id AND b.ip = n.ip
      ORDER BY n.ip, n.last_seen DESC, n.server_id
    `).iterate(start, end);
    function finish(r) {
      if (!r) return;
      unique++;
      total += r.hits;
      r.volume = Math.min(30, Math.floor(Math.log2(Math.max(1, r.hits))) * 5);
      r.spread = Math.min(20, (r.nodes - 1) * 10);
      r.score = r.severity + r.volume + r.spread;
      addTop(sources, r, 10);
      if (r.country) {
        located += r.hits;
        if (!countries.has(r.country)) countries.set(r.country, { code: r.country, hits: 0, sources: 0, top: [] });
        const c = countries.get(r.country);
        c.hits += r.hits;
        c.sources++;
        addTop(c.top, r, 3);
      }
      if (r.asn) {
        identified += r.hits;
        if (!networks.has(r.asn)) networks.set(r.asn, { asn: r.asn, provider: r.provider, hits: 0, sources: 0 });
        const n = networks.get(r.asn);
        n.hits += r.hits;
        n.sources++;
      }
    }
    let current;
    for (const row of rows) {
      if (current?.ip !== row.ip) {
        finish(current);
        current = { ip: row.ip, hits: 0, nodes: 0, severity: 0, country: null, asn: null, provider: '' };
      }
      current.hits += row.hits;
      current.nodes++;
      current.severity = Math.max(row.severity, current.severity);
      if (!current.country && /^[A-Z]{2}$/.test(row.country)) current.country = row.country;
      if (!current.asn && row.asn) {
        current.asn = row.asn;
        current.provider = row.provider;
      }
    }
    finish(current);
    return {
      total, unique, located, identified, heat, sources, nodes,
      countries: [...countries.values()].sort((a, b) => b.hits - a.hits || a.code.localeCompare(b.code)),
      networks: [...networks.values()].sort((a, b) => b.hits - a.hits || a.asn - b.asn).slice(0, 10),
    };
  }

  function buildAnalytics(days) {
    const start = analyticsStartDate(days);
    const end = new Date(start);
    end.setUTCDate(end.getUTCDate() + days);
    const startIso = start.toISOString();
    const endIso = end.toISOString();

    const eventTotals = db.prepare(`
      SELECT COALESCE(SUM(count), 0) AS total_events
      FROM plg_sirena_events
      WHERE ts >= ? AND ts < ?
    `).get(startIso, endIso);
    const alertTotals = db.prepare(`
      SELECT COUNT(*) AS total_alerts
      FROM plg_sirena_alerts
      WHERE first_seen_at >= ? AND first_seen_at < ?
    `).get(startIso, endIso);
    const openAlertTotals = db.prepare(`
      SELECT COUNT(*) AS open_alerts
      FROM plg_sirena_alerts
      WHERE status = 'open'
    `).get();
    const affectedNodes = db.prepare(`
      SELECT COUNT(DISTINCT server_id) AS c
      FROM plg_sirena_events
      WHERE ts >= ? AND ts < ?
    `).get(startIso, endIso);

    const eventDailyRows = db.prepare(`
      SELECT substr(ts, 1, 10) AS date, COALESCE(SUM(count), 0) AS events
      FROM plg_sirena_events
      WHERE ts >= ? AND ts < ?
      GROUP BY substr(ts, 1, 10)
      ORDER BY date ASC
      LIMIT 31
    `).all(startIso, endIso);
    const alertDailyRows = db.prepare(`
      SELECT substr(first_seen_at, 1, 10) AS date, COUNT(*) AS alerts
      FROM plg_sirena_alerts
      WHERE first_seen_at >= ? AND first_seen_at < ?
      GROUP BY substr(first_seen_at, 1, 10)
      ORDER BY date ASC
      LIMIT 31
    `).all(startIso, endIso);
    const eventDaily = new Map(eventDailyRows.map((row) => [row.date, Number(row.events || 0)]));
    const alertDaily = new Map(alertDailyRows.map((row) => [row.date, Number(row.alerts || 0)]));
    const daily = [];
    for (let i = 0; i < days; i++) {
      const day = new Date(start);
      day.setUTCDate(day.getUTCDate() + i);
      const key = day.toISOString().slice(0, 10);
      daily.push({ date: key, events: eventDaily.get(key) || 0, alerts: alertDaily.get(key) || 0 });
    }

    const groupRows = db.prepare(`
      SELECT src_ip AS source,
        COUNT(DISTINCT server_id) AS node_count,
        COALESCE(SUM(count), 0) AS total_count,
        MAX(ts) AS last_at,
        MAX(CASE severity
          WHEN 'critical' THEN 4
          WHEN 'high' THEN 3
          WHEN 'medium' THEN 2
          WHEN 'low' THEN 1
          ELSE 0
        END) AS severity_rank
      FROM plg_sirena_events
      WHERE ts >= ? AND ts < ? AND src_ip IS NOT NULL AND src_ip != ''
      GROUP BY src_ip
      HAVING COUNT(DISTINCT server_id) >= 2
      ORDER BY total_count DESC, last_at DESC, source ASC
      LIMIT ?
    `).all(startIso, endIso, ANALYTICS_GROUP_LIMIT);

    const nodeNamesBySource = new Map();
    if (groupRows.length) {
      const sources = groupRows.map((row) => row.source);
      const placeholders = sources.map(() => '?').join(',');
      const nodeRows = db.prepare(`
        SELECT e.src_ip AS source, e.server_id, COALESCE(s.name, '#' || e.server_id) AS node_name
        FROM plg_sirena_events e
        LEFT JOIN servers s ON s.id = e.server_id
        WHERE e.ts >= ? AND e.ts < ? AND e.src_ip IN (${placeholders})
        GROUP BY e.src_ip, e.server_id
        ORDER BY e.src_ip ASC, node_name ASC
      `).all(startIso, endIso, ...sources);
      for (const row of nodeRows) {
        if (!nodeNamesBySource.has(row.source)) nodeNamesBySource.set(row.source, []);
        nodeNamesBySource.get(row.source).push(String(row.node_name));
      }
    }
    const groups = groupRows.map((row) => ({
      source: String(row.source),
      nodes: nodeNamesBySource.get(row.source) || [],
      count: Number(row.total_count || 0),
      severity: ANALYTICS_SEVERITY_BY_RANK[Number(row.severity_rank || 0)] || 'info',
      last_at: String(row.last_at),
    }));

    const categories = db.prepare(`
      SELECT category, COALESCE(SUM(count), 0) AS total_count
      FROM plg_sirena_events
      WHERE ts >= ? AND ts < ?
      GROUP BY category
      ORDER BY total_count DESC, category ASC
      LIMIT ?
    `).all(startIso, endIso, ANALYTICS_CATEGORY_LIMIT).map((row) => ({
      category: String(row.category),
      count: Number(row.total_count || 0),
    }));

    const actions = db.prepare(`
      SELECT created_at AS ts, action, actor, detail
      FROM plg_sirena_audit_actions
      WHERE created_at >= ? AND created_at < ?
      ORDER BY created_at DESC, id DESC
      LIMIT ?
    `).all(startIso, endIso, ANALYTICS_ACTION_LIMIT).map((row) => ({
      ts: String(row.ts),
      action: String(row.action),
      actor: String(row.actor),
      detail: String(row.detail || ''),
    }));

    return {
      days,
      total_events: Number(eventTotals?.total_events || 0),
      total_alerts: Number(alertTotals?.total_alerts || 0),
      open_alerts: Number(openAlertTotals?.open_alerts || 0),
      affected_nodes: Number(affectedNodes?.c || 0),
      daily,
      groups,
      categories,
      actions,
      threats: threatAnalytics(startIso, endIso),
    };
  }

  function buildMitreMatrix(days) {
    const start = analyticsStartDate(days);
    const end = new Date(start);
    end.setUTCDate(end.getUTCDate() + days);
    const startIso = start.toISOString();
    const endIso = end.toISOString();
    const mitreRows = db.prepare(`
      SELECT
        COALESCE(NULLIF(mitre_tactic, ''), 'Other') AS tactic,
        mitre_technique AS technique,
        COALESCE(SUM(count), 0) AS events,
        MAX(CASE severity
          WHEN 'critical' THEN 4
          WHEN 'high' THEN 3
          WHEN 'medium' THEN 2
          WHEN 'low' THEN 1
          ELSE 0
        END) AS sev_rank
      FROM plg_sirena_events
      WHERE ts >= ? AND ts < ? AND mitre_technique IS NOT NULL AND mitre_technique != ''
      GROUP BY tactic, mitre_technique
      ORDER BY events DESC, mitre_technique ASC
      LIMIT 40
    `).all(startIso, endIso);
    const mitreAlertsMap = new Map(
      db.prepare(`
        SELECT mitre_technique AS technique, COUNT(*) AS c
        FROM plg_sirena_alerts
        WHERE first_seen_at >= ? AND first_seen_at < ? AND mitre_technique IS NOT NULL AND mitre_technique != ''
        GROUP BY mitre_technique
      `).all(startIso, endIso).map((r) => [String(r.technique), Number(r.c || 0)])
    );
    return mitreRows.map((r) => ({
      tactic: String(r.tactic),
      technique: String(r.technique),
      events: Number(r.events || 0),
      alerts: mitreAlertsMap.get(String(r.technique)) || 0,
      max_severity: ANALYTICS_SEVERITY_BY_RANK[Number(r.sev_rank || 0)] || 'info',
    }));
  }

  function openIncidentsWidgetData() {
    const row = db.prepare(`
      SELECT COUNT(*) AS total,
        SUM(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END) AS critical_count,
        SUM(CASE WHEN severity = 'high' THEN 1 ELSE 0 END) AS high_count,
        SUM(CASE WHEN severity = 'medium' THEN 1 ELSE 0 END) AS medium_count
      FROM plg_sirena_alerts
      WHERE status = 'open'
    `).get();
    const total = Number(row?.total || 0);
    const critical = Number(row?.critical_count || 0);
    const high = Number(row?.high_count || 0);
    const medium = Number(row?.medium_count || 0);
    const tone = total === 0 ? 'ok' : critical > 0 ? 'bad' : (high > 0 || medium > 0) ? 'warn' : 'info';
    return {
      value: String(total),
      detail: total === 0
        ? 'Открытых инцидентов нет'
        : `Критичных: ${critical}, высоких: ${high}, средних: ${medium}`,
      tone,
    };
  }

  // ---- Menu & Lifecycle Hooks ----
  if (typeof ctx.registerMenu === 'function') {
    ctx.registerMenu([
      { id: 'overview', label: 'Обзор', icon: 'activity', guestAllowed: false },
      { id: 'security', label: 'Центр безопасности', icon: 'shield', guestAllowed: false },
      { id: 'analytics', label: 'Аналитика', icon: 'activity', guestAllowed: false },
      { id: 'events', label: 'События', icon: 'scan-search', guestAllowed: false },
      { id: 'alerts', label: 'Инциденты', icon: 'shield', guestAllowed: false },
      { id: 'ports', label: 'Порты', icon: 'globe', guestAllowed: false },
      { id: 'nodes', label: 'Ноды', icon: 'server', guestAllowed: false },
      { id: 'response', label: 'Реагирование', icon: 'zap', guestAllowed: false },
    ]);
  }

  if (typeof ctx.registerDashboardWidget === 'function') {
    ctx.registerDashboardWidget({
      id: 'sirena-open-incidents',
      title: 'Сирена: открытые инциденты',
      load: async () => openIncidentsWidgetData(),
    });
  }

  ctx.registerAgentServices?.((serverId) => {
    const row = db.prepare('SELECT installed FROM plg_sirena_nodes WHERE server_id = ?').get(serverId);
    return row?.installed ? ['velafall-sirena.service'] : [];
  });

  ctx.registerNodeBadges((server) => {
    const row = db.prepare('SELECT installed FROM plg_sirena_nodes WHERE server_id = ?').get(server.id);
    return row?.installed ? ['Сирена SIEM'] : [];
  });

  ctx.registerUninstallBlocker(() => {
    return db.prepare(`
      SELECT n.server_id AS serverId, s.name AS name
      FROM plg_sirena_nodes n
      JOIN servers s ON s.id = n.server_id
      WHERE n.installed = 1
    `).all();
  });

  ctx.registerNodeTeardown(async (server) => {
    const row = db.prepare('SELECT installed FROM plg_sirena_nodes WHERE server_id = ?').get(server.id);
    if (row?.installed) await ssh.runExclusive(server.id, async () => {
      await runNodeScript(server, { SIRENA_MODE: 'remove' }, 45000);
    });
    transaction(() => {
      db.prepare('DELETE FROM plg_sirena_alert_events WHERE alert_id IN (SELECT id FROM plg_sirena_alerts WHERE server_id = ?)').run(server.id);
      db.prepare('DELETE FROM plg_sirena_responses WHERE alert_id IN (SELECT id FROM plg_sirena_alerts WHERE server_id = ?)').run(server.id);
      db.prepare('DELETE FROM plg_sirena_nodes WHERE server_id = ?').run(server.id);
      db.prepare('DELETE FROM plg_sirena_alert_notes WHERE alert_id IN (SELECT id FROM plg_sirena_alerts WHERE server_id = ?)').run(server.id);
      db.prepare('DELETE FROM plg_sirena_events WHERE server_id = ?').run(server.id);
      db.prepare('DELETE FROM plg_sirena_alerts WHERE server_id = ?').run(server.id);
      db.prepare('DELETE FROM plg_sirena_automation WHERE server_id = ?').run(server.id);
      db.prepare('DELETE FROM plg_sirena_decisions WHERE server_id = ?').run(server.id);
      lookupCursor.delete(server.id);
      db.prepare('DELETE FROM plg_sirena_sources WHERE server_id = ?').run(server.id);
      db.prepare('DELETE FROM plg_sirena_block_history WHERE server_id = ?').run(server.id);
      db.prepare('DELETE FROM plg_sirena_blocks WHERE server_id = ?').run(server.id);
      db.prepare('DELETE FROM plg_sirena_node_ports WHERE server_id = ?').run(server.id);
      db.prepare('DELETE FROM plg_sirena_port_baselines WHERE server_id = ?').run(server.id);
      db.prepare('DELETE FROM plg_sirena_node_fail2ban WHERE server_id = ?').run(server.id);
      db.prepare('DELETE FROM plg_sirena_audit_policy WHERE server_id=?').run(server.id);
      db.prepare('DELETE FROM plg_sirena_audit_history WHERE server_id=?').run(server.id);
      db.prepare('DELETE FROM plg_sirena_audit_baseline WHERE server_id=?').run(server.id);
      db.prepare('DELETE FROM plg_sirena_collector_baseline WHERE server_id=?').run(server.id);
      db.prepare('DELETE FROM plg_sirena_transitions WHERE target=?').run('linux/'+server.id);
      db.prepare('DELETE FROM plg_sirena_node_hygiene WHERE server_id = ?').run(server.id);
    });
  });

  // ---- Background Scheduler & Auto-Upgrade ----
  const UPGRADE_RETRY_COOLDOWN_MS = 10 * 60 * 1000;
  const upgradeRetryAfter = new Map();
  let lastPollAt = 0;
  let lastCleanupAt = 0;
  let pollRunning = false;

  async function installNodeAgent(server, modules, { isUpgrade = false, previousVersion = '' } = {}) {
    const result = await ssh.runExclusive(server.id, async () => {
      const agentCfg = await agentConfig(server, modules);
      const stdout = await runNodeScript(server, {
        SIRENA_MODE: 'install',
        SIRENA_MOD_AUDITD: modules.auditd ? '1' : '0',
      }, 150000, { agent: AGENT_SCRIPT, config: agentCfg }, isUpgrade);

      const st = readAgentReply(stdout);
      const now = nowIso();
      db.prepare(`
        INSERT INTO plg_sirena_nodes
          (server_id, installed, agent_version, auditd_mode, firewall_backend, modules_json, last_sync_at, last_error, status, installed_at)
        VALUES (?, 1, ?, ?, ?, ?, ?, NULL, ?, ?)
        ON CONFLICT(server_id) DO UPDATE SET
          last_cursor = CASE WHEN installed = 0 THEN 0 ELSE last_cursor END,
          installed_at = CASE WHEN installed = 0 THEN excluded.installed_at ELSE installed_at END,
          installed = 1,
          agent_version = excluded.agent_version,
          auditd_mode = excluded.auditd_mode,
          firewall_backend = excluded.firewall_backend,
          modules_json = excluded.modules_json,
          last_sync_at = excluded.last_sync_at,
          last_error = NULL,
          status = excluded.status
      `).run(
        server.id,
        st.agent_version || AGENT_VERSION,
        st.auditd_mode || 'unknown',
        st.firewall_backend || 'none',
        JSON.stringify(modules),
        now,
        st.running ? 'running' : 'stopped',
        now
      );
      return st;
    });

    upgradeRetryAfter.delete(server.id);
    const nextVersion = result.agent_version || AGENT_VERSION;
    if (isUpgrade) {
      const fromLabel = previousVersion ? `v${previousVersion} → ` : '';
      logEvent('info', `Автообновление агента Сирена SIEM на ноде «${server.name}» (${fromLabel}v${nextVersion}, auditd: ${result.auditd_mode || 'unknown'})`, server.id);
    } else {
      logEvent('info', `Установлен агент Сирена SIEM на ноду «${server.name}» (auditd: ${result.auditd_mode || 'unknown'})`, server.id);
    }
    notifyLive();
    return result;
  }

  ctx.scheduleInterval(async () => {
    if (migration.isBackgroundPaused() || pollRunning) return;
    const settings = getSettings();
    const now = Date.now();
    if (now - lastPollAt < settings.poll_interval_sec * 1000) return;

    pollRunning = true;
    lastPollAt = now;
    try {
      const installed = db.prepare(`
        SELECT s.*, n.agent_version AS sirena_agent_version, n.modules_json AS sirena_modules_json
        FROM servers s
        JOIN plg_sirena_nodes n ON n.server_id = s.id
        WHERE n.installed = 1 AND s.remote_panel_id IS NULL
      `).all();

      for (const srv of installed) {
        if (migration.isBackgroundPaused()) break;
        const currentVer = String(srv.sirena_agent_version || '').trim();
        if (currentVer !== AGENT_VERSION && Date.now() >= (upgradeRetryAfter.get(srv.id) || 0)) {
          const savedModules = normalizeModules(parseJsonSafe(srv.sirena_modules_json || '{}', DEFAULT_MODULES));
          try {
            await installNodeAgent(srv, savedModules, { isUpgrade: true, previousVersion: currentVer });
          } catch (err) {
            upgradeRetryAfter.set(srv.id, Date.now() + UPGRADE_RETRY_COOLDOWN_MS);
            const msg = String(err?.message || err || 'Ошибка автообновления агента').slice(0, 400);
            db.prepare('UPDATE plg_sirena_nodes SET last_error = ? WHERE server_id = ?').run(msg, srv.id);
          }
        }
        if (migration.isBackgroundPaused()) break;
        try {
          await pullNodeEvents(srv);
        } catch {
          // error already recorded on node row
        }
      }

      try { monitorFleet(Date.now()); }
      catch { logEvent('warn','Сирена · не удалось проверить состояние агентов'); }
      await expireOldBlocks();
      try { await runScheduledAudit(); }
      catch { logEvent('warn', 'Сирена · ошибка планировщика аудита'); }
      try { await sendScheduledReports(Date.now()); }
      catch { logEvent('warn', 'Сирена · не удалось сформировать отчёт'); }

      if (now - lastCleanupAt >= 15 * 60 * 1000) {
        lastCleanupAt = now;
        runRetentionCleanup();
      }
    } finally {
      pollRunning = false;
    }
  }, 15_000);

  // ---- HTTP Routes ----

  router.get('/analytics', asyncHandler(async (req, res) => {
    requireAdmin(req);
    res.json(buildAnalytics(parseAnalyticsDays(req.query?.days)));
  }));

  router.get('/analytics/mitre', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const days = parseAnalyticsDays(req.query?.days);
    res.json({ days, matrix: buildMitreMatrix(days) });
  }));

  router.get('/overview', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const nodes = getNodesList();
    const since24h = new Date(Date.now() - 24 * 3600 * 1000).toISOString();

    const ev24Row = db.prepare('SELECT COUNT(*) AS c FROM plg_sirena_events WHERE ts >= ?').get(since24h);
    const alertCounts = db.prepare(`
      SELECT
        SUM(CASE WHEN status = 'open' THEN 1 ELSE 0 END) AS open_alerts,
        SUM(CASE WHEN status = 'open' AND severity = 'critical' THEN 1 ELSE 0 END) AS critical_alerts,
        SUM(CASE WHEN status = 'open' AND severity = 'high' THEN 1 ELSE 0 END) AS high_alerts
      FROM plg_sirena_alerts
    `).get();
    const activeBlocksRow = db.prepare('SELECT COUNT(*) AS c FROM plg_sirena_blocks WHERE active = 1').get();

    const sevRows = db.prepare('SELECT severity, COUNT(*) AS c FROM plg_sirena_events WHERE ts >= ? GROUP BY severity').all(since24h);
    const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const r of sevRows) {
      if (r.severity in bySeverity) bySeverity[r.severity] = Number(r.c || 0);
    }

    const byCategory = db.prepare(
      'SELECT category, COUNT(*) AS count FROM plg_sirena_events WHERE ts >= ? GROUP BY category ORDER BY count DESC'
    ).all(since24h).map((r) => ({ category: r.category, count: Number(r.count || 0) }));

    const hourRows = db.prepare(`
      SELECT substr(ts, 1, 13) AS h,
        COUNT(*) AS total,
        SUM(CASE WHEN severity IN ('high', 'critical') THEN 1 ELSE 0 END) AS high_plus
      FROM plg_sirena_events
      WHERE ts >= ?
      GROUP BY h
      ORDER BY h ASC
    `).all(since24h);
    const hourMap = new Map(hourRows.map((r) => [r.h, { total: Number(r.total || 0), high_plus: Number(r.high_plus || 0) }]));
    const timeline24h = [];
    const nowMs = Date.now();
    for (let i = 23; i >= 0; i--) {
      const d = new Date(nowMs - i * 3600 * 1000);
      const key = d.toISOString().slice(0, 13);
      const entry = hourMap.get(key) || { total: 0, high_plus: 0 };
      timeline24h.push({ hour: `${key.slice(11, 13)}:00`, total: entry.total, high_plus: entry.high_plus });
    }

    const blockedIp = db.prepare('SELECT 1 FROM plg_sirena_blocks WHERE active = 1 AND ip = ? LIMIT 1');
    const topIps = db.prepare(`
      SELECT src_ip AS ip, SUM(count) AS count, COUNT(DISTINCT server_id) AS nodes
      FROM plg_sirena_events
      WHERE ts >= ? AND src_ip IS NOT NULL AND src_ip != '' AND severity IN ('medium', 'high', 'critical')
      GROUP BY src_ip
      ORDER BY count DESC
      LIMIT 10
    `).all(since24h).map((r) => ({
      ip: r.ip,
      count: Number(r.count || 0),
      nodes: Number(r.nodes || 0),
      blocked: Boolean(blockedIp.get(r.ip)),
    }));

    const recentAlerts = db.prepare(`
      SELECT a.*, s.name AS server_name
      FROM plg_sirena_alerts a
      LEFT JOIN servers s ON s.id = a.server_id
      WHERE a.status NOT IN ('resolved', 'false_positive')
      ORDER BY a.last_seen_at DESC
      LIMIT 8
    `).all().map((a) => ({ ...a, is_blocked: Boolean(a.src_ip && blockedIp.get(a.src_ip)) }));

    res.json({
      summary: {
        total_nodes: nodes.length,
        installed_nodes: nodes.filter((n) => n.installed).length,
        running_nodes: nodes.filter((n) => n.status === 'running').length,
        events_24h: Number(ev24Row?.c || 0),
        open_alerts: Number(alertCounts?.open_alerts || 0),
        critical_alerts: Number(alertCounts?.critical_alerts || 0),
        high_alerts: Number(alertCounts?.high_alerts || 0),
        active_blocks: Number(activeBlocksRow?.c || 0),
      },
      by_severity: bySeverity,
      by_category: byCategory,
      timeline_24h: timeline24h,
      top_ips: topIps,
      windows: windowsFleet(),
      recent_alerts: recentAlerts,
      nodes,
    });
  }));

  router.get('/nodes', asyncHandler(async (req, res) => {
    requireAdmin(req);
    res.json({ nodes: getNodesList().map(n=>({...n,history:recentTransitions('linux/'+n.server_id)})),
      windows: windowsFleet(Date.now(),true) });
  }));

  router.post('/nodes/:id/install', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const serverId = parseId(req.params.id);
    const server = loadLocalServer(serverId);
    const modules = normalizeModules(req.body?.modules);
    await installNodeAgent(server, modules, { isUpgrade: false });
    const node = getNodesList().find((n) => n.server_id === server.id);
    res.json({ ok: true, node });
  }));

  router.post('/nodes/:id/sync', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const serverId = parseId(req.params.id);
    const server = loadLocalServer(serverId);
    const pullRes = await pullNodeEvents(server);
    const node = getNodesList().find((n) => n.server_id === server.id);
    res.json({ ok: true, ...pullRes, node });
  }));

  router.post('/nodes/:id/remove', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const serverId = parseId(req.params.id);
    const server = loadLocalServer(serverId);

    await ssh.runExclusive(server.id, async () => {
      await runNodeScript(server, { SIRENA_MODE: 'remove' }, 60000);
    });

    transaction(() => {
      db.prepare('DELETE FROM plg_sirena_audit_policy WHERE server_id=?').run(server.id);
      db.prepare("UPDATE plg_sirena_automation SET mode = 'off', revision = ? WHERE server_id = ?").run(randomUUID(), server.id);
      db.prepare("UPDATE plg_sirena_nodes SET installed = 0, last_cursor = 0, status = 'not_installed', last_error = NULL WHERE server_id = ?").run(server.id);
      db.prepare(`INSERT INTO plg_sirena_block_history(server_id, ip, action, actor, reason, expires_at, ts)
        SELECT server_id, ip, 'Агент удалён', ?, reason, expires_at, ? FROM plg_sirena_blocks
        WHERE server_id = ? AND active = 1`).run(operatorActor(req), nowIso(), server.id);
      db.prepare('UPDATE plg_sirena_blocks SET active = 0 WHERE server_id = ?').run(server.id);
    });

    logEvent('info', `Агент Сирена SIEM удалён с ноды «${server.name}»`, server.id);
    notifyLive();
    res.json({ ok: true });
  }));

  router.get('/nodes/:id/logs', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const serverId = parseId(req.params.id);
    const server = loadLocalServer(serverId);
    const lines = clampInt(req.query.lines, 10, 1000, 120);
    const stdout = await ssh.runExclusive(server.id, async () =>
      runNodeScript(server, { SIRENA_MODE: 'logs', SIRENA_LOG_LINES: String(lines) }, 25000)
    );
    const logs = extractMarked(stdout, LOGS_START, LOGS_END) ?? stdout;
    res.json({ logs });
  }));

  function buildAlertEventsClause(alert) {
    const orParts = [
      'e.id IN (SELECT event_id FROM plg_sirena_alert_events WHERE alert_id = ?)',
      "(',' || COALESCE(e.incident_tags, '') || ',') LIKE ?",
    ];
    const orParams = [Number(alert.id), `%,inc:${Number(alert.id)},%`];

    if (alert.sample_event_id) {
      orParts.push('e.id = ?');
      orParams.push(Number(alert.sample_event_id));
    }

    const ruleConds = ['e.server_id = ?'];
    const ruleParams = [Number(alert.server_id)];
    const firstMs = Date.parse(alert.first_seen_at || '');
    const lastMs = Date.parse(alert.last_seen_at || '');
    if (Number.isFinite(firstMs)) {
      ruleConds.push('e.ts >= ?');
      ruleParams.push(new Date(firstMs - 45 * 60 * 1000).toISOString());
    }
    if (Number.isFinite(lastMs)) {
      ruleConds.push('e.ts <= ?');
      ruleParams.push(new Date(lastMs + 10 * 60 * 1000).toISOString());
    }

    const fp = String(alert.fingerprint || '');
    const sliceAfter = (prefix) => (fp.startsWith(prefix) ? fp.slice(prefix.length) : '');
    let matchedRule = true;

    switch (alert.rule_id) {
      case 'ssh_bruteforce':
        ruleConds.push("e.event_type = 'ssh_failed'");
        if (alert.src_ip) { ruleConds.push('e.src_ip = ?'); ruleParams.push(alert.src_ip); }
        break;
      case 'ssh_compromise_suspected':
        ruleConds.push("e.event_type IN ('ssh_failed', 'ssh_login')");
        if (alert.src_ip) { ruleConds.push('e.src_ip = ?'); ruleParams.push(alert.src_ip); }
        break;
      case 'suspicious_exec':
        ruleConds.push("e.event_type = 'suspicious_exec'");
        if (alert.process_name) { ruleConds.push('e.process_name = ?'); ruleParams.push(alert.process_name); }
        if (alert.description) {
          ruleConds.push('(e.cmdline = ? OR e.summary = ? OR e.title = ?)');
          ruleParams.push(alert.description, alert.description, alert.title || '');
        }
        break;
      case 'fim_critical': {
        ruleConds.push("e.event_type IN ('fim_modified', 'fim_created', 'fim_deleted')");
        const tail = sliceAfter(`fim:${alert.server_id}:`);
        if (tail) {
          ruleConds.push('(e.file_path = ? OR e.title = ?)');
          ruleParams.push(tail, alert.title || tail);
        } else if (alert.title) {
          ruleConds.push('e.title = ?');
          ruleParams.push(alert.title);
        }
        break;
      }
      case 'new_listen_port': {
        ruleConds.push("e.event_type = 'listen_added'");
        const tail = sliceAfter(`listen:${alert.server_id}:`);
        const sep = tail.indexOf(':');
        const portStr = sep >= 0 ? tail.slice(0, sep) : tail;
        const portNum = Number(portStr);
        if (Number.isInteger(portNum) && portNum > 0) {
          ruleConds.push('e.dst_port = ?');
          ruleParams.push(portNum);
        }
        if (alert.process_name) {
          ruleConds.push('e.process_name = ?');
          ruleParams.push(alert.process_name);
        } else if (!(Number.isInteger(portNum) && portNum > 0) && alert.title) {
          ruleConds.push('e.title = ?');
          ruleParams.push(alert.title);
        }
        break;
      }
      case 'port_scan':
        ruleConds.push("e.event_type = 'port_scan'");
        if (alert.src_ip) { ruleConds.push('e.src_ip = ?'); ruleParams.push(alert.src_ip); }
        break;
      case 'user_privilege_change':
        ruleConds.push("e.event_type = 'user_change'");
        if (alert.description) {
          ruleConds.push('(e.summary = ? OR e.title = ?)');
          ruleParams.push(alert.description, alert.title || '');
        }
        break;
      case 'docker_exec_alert':
        ruleConds.push("e.event_type = 'docker_event' AND e.summary LIKE '%exec%'");
        if (alert.title) { ruleConds.push('e.title = ?'); ruleParams.push(alert.title); }
        break;
      case 'wp_bruteforce': {
        const tail = sliceAfter(`wp_bf:${alert.server_id}:`);
        const evType = tail.split(':')[0];
        if (evType === 'wp_login_bruteforce' || evType === 'wp_xmlrpc_abuse') {
          ruleConds.push('e.event_type = ?');
          ruleParams.push(evType);
        } else {
          ruleConds.push("e.event_type IN ('wp_login_bruteforce', 'wp_xmlrpc_abuse')");
        }
        if (alert.src_ip) { ruleConds.push('e.src_ip = ?'); ruleParams.push(alert.src_ip); }
        break;
      }
      case 'wp_webshell_upload': {
        ruleConds.push("e.event_type = 'wp_php_in_uploads'");
        const tail = sliceAfter(`wp_sh:${alert.server_id}:`);
        if (tail) {
          ruleConds.push('(e.file_path = ? OR e.title = ?)');
          ruleParams.push(tail, alert.title || tail);
        }
        break;
      }
      case 'web_attack': {
        const tail = sliceAfter(`web:${alert.server_id}:`);
        const evType = tail.split(':')[0];
        if (['web_rce', 'web_sqli', 'web_traversal', 'web_sensitive_probe', 'web_scanner', 'web_auth_failed', 'web_rate_limited'].includes(evType)) {
          ruleConds.push('e.event_type = ?');
          ruleParams.push(evType);
        } else {
          ruleConds.push("e.event_type IN ('web_rce', 'web_sqli', 'web_traversal', 'web_sensitive_probe', 'web_scanner', 'web_auth_failed', 'web_rate_limited')");
        }
        if (alert.src_ip) { ruleConds.push('e.src_ip = ?'); ruleParams.push(alert.src_ip); }
        break;
      }
      case 'db_bruteforce':
        ruleConds.push("e.event_type = 'db_auth_failed'");
        if (alert.src_ip) { ruleConds.push('e.src_ip = ?'); ruleParams.push(alert.src_ip); }
        if (alert.process_name) { ruleConds.push('e.process_name = ?'); ruleParams.push(alert.process_name); }
        break;
      case 'mail_bruteforce':
        ruleConds.push("e.event_type = 'mail_auth_failed'");
        if (alert.src_ip) { ruleConds.push('e.src_ip = ?'); ruleParams.push(alert.src_ip); }
        if (alert.process_name) { ruleConds.push('e.process_name = ?'); ruleParams.push(alert.process_name); }
        break;
      default:
        if (alert.src_ip) {
          ruleConds.push('e.src_ip = ?');
          ruleParams.push(alert.src_ip);
        } else if (alert.process_name) {
          ruleConds.push('e.process_name = ?');
          ruleParams.push(alert.process_name);
        } else {
          matchedRule = false;
        }
        break;
    }

    if (matchedRule) {
      orParts.push(`(${ruleConds.join(' AND ')})`);
      orParams.push(...ruleParams);
    }

    return { sql: `(${orParts.join(' OR ')})`, params: orParams };
  }

  function buildEventFilters(query) {
    const where = [];
    const params = [];
    let alertMeta = null;

    if (query.alert_id !== undefined && String(query.alert_id).trim() !== '') {
      const aid = Number(query.alert_id);
      if (!Number.isInteger(aid) || aid <= 0) {
        where.push('1 = 0');
      } else {
        const alert = db.prepare('SELECT * FROM plg_sirena_alerts WHERE id = ?').get(aid);
        if (!alert) {
          where.push('1 = 0');
        } else {
          alertMeta = {
            id: Number(alert.id),
            server_id: Number(alert.server_id),
            rule_id: alert.rule_id,
            severity: alert.severity,
            status: alert.status,
            title: alert.title,
            src_ip: alert.src_ip || null,
            event_count: Number(alert.event_count || 0),
          };
          const clause = buildAlertEventsClause(alert);
          where.push(clause.sql);
          params.push(...clause.params);
        }
      }
    }
    if (query.server_id) {
      const sid = Number(query.server_id);
      if (Number.isInteger(sid) && sid > 0) {
        where.push('e.server_id = ?');
        params.push(sid);
      }
    }
    if (query.category && VALID_CATEGORIES.has(String(query.category))) {
      where.push('e.category = ?');
      params.push(String(query.category));
    }
    if (query.severity && VALID_SEVERITIES.has(String(query.severity))) {
      where.push('e.severity = ?');
      params.push(String(query.severity));
    }
    if (query.src_ip && String(query.src_ip).trim()) {
      where.push('e.src_ip = ?');
      params.push(String(query.src_ip).trim());
    }
    if (query.username && String(query.username).trim()) {
      where.push('e.username LIKE ?');
      params.push(`%${String(query.username).trim()}%`);
    }
    if (query.q && String(query.q).trim()) {
      const qRaw = String(query.q).trim();
      const tagMatch = qRaw.match(/^(?:#|inc:|incident:|alert:)(\d+)$/i);
      if (tagMatch) {
        const tagAid = Number(tagMatch[1]);
        const tagAlert = db.prepare('SELECT * FROM plg_sirena_alerts WHERE id = ?').get(tagAid);
        if (tagAlert) {
          const clause = buildAlertEventsClause(tagAlert);
          where.push(clause.sql);
          params.push(...clause.params);
        } else {
          where.push("(e.id IN (SELECT event_id FROM plg_sirena_alert_events WHERE alert_id = ?) OR (',' || COALESCE(e.incident_tags, '') || ',') LIKE ?)");
          params.push(tagAid, `%,inc:${tagAid},%`);
        }
      } else {
        const pattern = `%${qRaw}%`;
        where.push('(e.title LIKE ? OR e.summary LIKE ? OR e.cmdline LIKE ? OR e.raw_log LIKE ? OR e.src_ip LIKE ? OR e.dst_ip LIKE ? OR e.username LIKE ? OR e.process_name LIKE ? OR e.event_type LIKE ? OR e.category LIKE ? OR e.file_path LIKE ? OR e.mitre_technique LIKE ? OR e.mitre_tactic LIKE ? OR e.incident_tags LIKE ? OR e.details_json LIKE ?)');
        params.push(pattern, pattern, pattern, pattern, pattern, pattern, pattern, pattern, pattern, pattern, pattern, pattern, pattern, pattern, pattern);
      }
    }
    if (query.from && String(query.from).trim()) {
      where.push('e.ts >= ?');
      params.push(String(query.from).trim());
    }
    if (query.to && String(query.to).trim()) {
      where.push('e.ts <= ?');
      params.push(String(query.to).trim());
    }
    return { sql: where.length ? `WHERE ${where.join(' AND ')}` : '', params, alert: alertMeta };
  }

  router.get('/events', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const limit = clampInt(req.query.limit, 1, 2000, 50);
    const offset = clampInt(req.query.offset, 0, 1000000, 0);
    const { sql, params, alert } = buildEventFilters(req.query);
    const totalRow = db.prepare(`SELECT COUNT(*) AS c FROM plg_sirena_events e ${sql}`).get(...params);
    const rows = db.prepare(`
      SELECT e.*, s.name AS server_name
      FROM plg_sirena_events e
      LEFT JOIN servers s ON s.id = e.server_id
      ${sql}
      ORDER BY e.ts DESC, e.id DESC
      LIMIT ? OFFSET ?
    `).all(...params, limit, offset).map((r) => ({
      ...r,
      alert_ids: parseEventAlertIds(r.incident_tags),
    }));
    res.json({ events: rows, total: Number(totalRow?.c || 0), ...(alert ? { alert } : {}) });
  }));

  router.get('/events/export', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const format = String(req.query.format || 'json').toLowerCase() === 'csv' ? 'csv' : 'json';
    const { sql, params } = buildEventFilters(req.query);
    const rows = db.prepare(`
      SELECT e.*, s.name AS server_name
      FROM plg_sirena_events e
      LEFT JOIN servers s ON s.id = e.server_id
      ${sql}
      ORDER BY e.ts DESC, e.id DESC
      LIMIT 5000
    `).all(...params);

    if (format === 'csv') {
      const headers = ['id', 'ts', 'server_name', 'severity', 'category', 'event_type', 'title', 'summary', 'src_ip', 'username', 'pid', 'process_name', 'cmdline', 'file_path', 'mitre_technique', 'count'];
      const lines = [headers.join(',')];
      for (const r of rows) {
        lines.push(headers.map((h) => csvEscape(r[h])).join(','));
      }
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', 'attachment; filename="sirena-events.csv"');
      res.send(lines.join('\n'));
      return;
    }

    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="sirena-events.json"');
    res.send(JSON.stringify(rows, null, 2));
  }));

  router.get('/alerts', asyncHandler(async (req, res) => {
    requireOperator(req);
    const limit = clampInt(req.query.limit, 1, 500, 50);
    const offset = clampInt(req.query.offset, 0, 100000, 0);
    const where = [];
    const params = [];

    if (req.query.status && VALID_ALERT_STATUSES.has(String(req.query.status))) {
      where.push('a.status = ?');
      params.push(String(req.query.status));
    }
    if (req.query.severity && VALID_SEVERITIES.has(String(req.query.severity))) {
      where.push('a.severity = ?');
      params.push(String(req.query.severity));
    }
    if (req.query.server_id) {
      const sid = Number(req.query.server_id);
      if (Number.isInteger(sid) && sid > 0) {
        where.push('a.server_id = ?');
        params.push(sid);
      }
    }
    const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
    const totalRow = db.prepare(`SELECT COUNT(*) AS c FROM plg_sirena_alerts a ${whereSql}`).get(...params);

    const cntRows = db.prepare('SELECT status, COUNT(*) AS c FROM plg_sirena_alerts GROUP BY status').all();
    const counts = { open: 0, ack: 0, investigating: 0, contained: 0, resolved: 0, false_positive: 0 };
    for (const r of cntRows) {
      if (r.status in counts) counts[r.status] = Number(r.c || 0);
    }

    const activeBlock = db.prepare('SELECT 1 FROM plg_sirena_blocks WHERE active = 1 AND server_id = ? AND ip = ?');

    const rows = db.prepare(`
      SELECT a.*, s.name AS server_name,
        (SELECT COUNT(*) FROM plg_sirena_alert_events ae WHERE ae.alert_id = a.id) AS linked_events_count,
        (SELECT COUNT(*) FROM plg_sirena_alert_notes an WHERE an.alert_id = a.id) AS notes_count
      FROM plg_sirena_alerts a
      LEFT JOIN servers s ON s.id = a.server_id
      ${whereSql}
      ORDER BY a.last_seen_at DESC, a.id DESC
      LIMIT ? OFFSET ?
    `).all(...params, limit, offset).map((a) => ({
      ...a,
      is_manual: Boolean(a.is_manual),
      tags: parseJsonSafe(a.tags_json || '[]', []),
      linked_events_count: Number(a.linked_events_count || 0),
      notes_count: Number(a.notes_count || 0),
      responses: db.prepare('SELECT actor, action, created_at FROM plg_sirena_responses WHERE alert_id = ? ORDER BY id DESC').all(a.id),
      is_blocked: Boolean(a.src_ip && activeBlock.get(a.server_id, a.src_ip)),
    }));

    const sshSummary = db.prepare(`
      SELECT COUNT(*) AS alerts, COUNT(DISTINCT src_ip) AS ips, COUNT(DISTINCT server_id) AS nodes
      FROM plg_sirena_alerts WHERE status = 'open' AND rule_id = 'ssh_bruteforce'
    `).get();
    res.json({ alerts: rows, total: Number(totalRow?.c || 0), counts, ssh_summary: sshSummary });
  }));

  router.patch('/alerts/:id', asyncHandler(async (req, res) => {
    requireOperator(req);
    const id = parseId(req.params.id);
    const b = req.body || {};
    const existing = db.prepare('SELECT * FROM plg_sirena_alerts WHERE id = ?').get(id);
    if (!existing) throw new HttpError(404, 'Инцидент не найден');

    const status = b.status !== undefined ? String(b.status) : existing.status;
    if (!VALID_ALERT_STATUSES.has(status)) {
      throw new HttpError(400, 'Недопустимый статус инцидента');
    }
    const severity = b.severity !== undefined ? String(b.severity) : existing.severity;
    if (!VALID_SEVERITIES.has(severity)) {
      throw new HttpError(400, 'Недопустимая критичность инцидента');
    }
    const title = b.title !== undefined ? sanitizeSingleLine(b.title, 200) || existing.title : existing.title;
    const description = b.description !== undefined ? String(b.description || '').slice(0, 2000) : existing.description;
    const hypothesis = b.hypothesis !== undefined ? String(b.hypothesis || '').slice(0, 2000) : (existing.hypothesis || '');
    const resolutionNote = b.resolution_note !== undefined ? String(b.resolution_note || '').slice(0, 2000) : (existing.resolution_note || '');
    const tags = Array.isArray(b.tags)
      ? [...new Set(b.tags.map((t) => sanitizeSingleLine(t, 32)).filter(Boolean))].slice(0, 12)
      : parseJsonSafe(existing.tags_json || '[]', []);

    const now = nowIso();
    const actor = operatorActor(req);
    transaction(() => {
      db.prepare(`
        UPDATE plg_sirena_alerts
        SET status = ?, severity = ?, title = ?, description = ?, hypothesis = ?, resolution_note = ?, tags_json = ?, updated_at = ?
        WHERE id = ?
      `).run(status, severity, title, description, hypothesis, resolutionNote, JSON.stringify(tags), now, id);
      if (existing.status !== status) {
        recordAuditAction(id, actor, 'status_change', incidentAuditDetail(existing, existing.status, status), now);
      }
      if (b.title !== undefined || b.hypothesis !== undefined || b.resolution_note !== undefined || b.tags !== undefined) {
        recordAuditAction(id, actor, 'case_update', `Обновлена карточка инцидента #${id} «${title}»`, now);
      }
    });
    refreshNodeCounters(existing.server_id);
    notifyLive();
    const updated = db.prepare('SELECT * FROM plg_sirena_alerts WHERE id = ?').get(id);
    res.json({ alert: { ...updated, is_manual: Boolean(updated.is_manual), tags: parseJsonSafe(updated.tags_json || '[]', []) } });
  }));

  router.post('/alerts/bulk-status', asyncHandler(async (req, res) => {
    requireOperator(req);
    const nextStatus = String(req.body?.status || '');
    if (!['ack', 'resolved'].includes(nextStatus)) {
      throw new HttpError(400, 'Недопустимый целевой статус');
    }
    const now = nowIso();
    const actor = operatorActor(req);
    let updated = 0;
    transaction(() => {
      if (req.body?.ids !== undefined) {
        const ids = selectedIds(req.body.ids);
        const idsJson = JSON.stringify(ids);
        const rows = db.prepare('SELECT * FROM plg_sirena_alerts WHERE id IN (SELECT value FROM json_each(?))').all(idsJson);
        const info = db.prepare(`UPDATE plg_sirena_alerts SET status = ?, updated_at = ?
          WHERE id IN (SELECT value FROM json_each(?)) AND status != ?`).run(nextStatus, now, idsJson, nextStatus);
        updated = Number(info.changes || 0);
        for (const row of rows) {
          if (row.status !== nextStatus) {
            recordAuditAction(row.id, actor, 'status_change', incidentAuditDetail(row, row.status, nextStatus), now);
          }
        }
      } else {
        const cur = VALID_ALERT_STATUSES.has(String(req.body?.current_status || 'open')) ? String(req.body?.current_status || 'open') : 'open';
        if (cur !== nextStatus) {
          const rows = db.prepare('SELECT * FROM plg_sirena_alerts WHERE status = ?').all(cur);
          const info = db.prepare('UPDATE plg_sirena_alerts SET status = ?, updated_at = ? WHERE status = ?').run(nextStatus, now, cur);
          updated = Number(info.changes || 0);
          for (const row of rows) {
            recordAuditAction(row.id, actor, 'status_change', incidentAuditDetail(row, row.status, nextStatus), now);
          }
        }
      }
    });
    for (const n of db.prepare('SELECT server_id FROM plg_sirena_nodes WHERE installed = 1').all()) {
      refreshNodeCounters(n.server_id);
    }
    notifyLive();
    res.json({ ok: true, updated });
  }));

  function blockEvent(row, action, actor) {
    db.prepare(`INSERT INTO plg_sirena_block_history
      (server_id, ip, action, actor, reason, expires_at, ts) VALUES (?, ?, ?, ?, ?, ?, ?)`)
      .run(row.server_id, row.ip, action, actor, row.reason, row.expires_at, nowIso());
  }

  async function releaseBlock(server, row, actor, action) {
    const out = await runNodeScript(server, {
      SIRENA_MODE: 'unblock', SIRENA_TARGET_IP: row.ip, SIRENA_BACKEND: row.backend,
    }, 30000);
    if (!out.split(/\r?\n/).includes(`UNBLOCKED:${row.ip}`)) {
      throw new HttpError(502, 'Нет подтверждения снятия блокировки');
    }
    transaction(() => {
      db.prepare('UPDATE plg_sirena_blocks SET active = 0 WHERE id = ?').run(row.id);
      blockEvent(row, action, actor);
      recordAuditAction(null, actor, 'unblock_ip', `${row.ip} · ${server.name} · ${action}`);
    });
  }

  router.get('/blocks/page', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const q = req.query;
    const where = ['b.active = 1'];
    const args = [];
    if (q.node) {
      where.push('b.server_id = ?');
      args.push(parseId(q.node));
    }
    if (q.country) {
      where.push("COALESCE(b.country, '') = ?");
      args.push(q.country === '?' ? '' : String(q.country));
    }
    if (q.term === 'permanent') where.push('b.expires_at IS NULL');
    if (q.term === 'temporary') where.push('b.expires_at IS NOT NULL');
    if (q.term === 'soon') {
      where.push('b.expires_at <= ?');
      args.push(new Date(Date.now() + 86400000).toISOString());
    }
    // SQLite NOCASE handles ASCII only. Escape GLOB syntax and match both cases.
    const search = String(q.search || '').trim().slice(0, 200);
    if (search) {
      const pattern = '*' + Array.from(search, c => {
        if (c === ']') return '[]]';
        if ('[*?'.includes(c)) return '[' + c + ']';
        const lower = c.toLowerCase(), upper = c.toUpperCase();
        return lower === upper ? c : '[' + lower + upper + ']';
      }).join('') + '*';
      where.push('(b.ip GLOB ? OR s.name GLOB ? OR b.reason GLOB ?)');
      args.push(pattern, pattern, pattern);
    }
    const from = `FROM plg_sirena_blocks b LEFT JOIN servers s ON s.id = b.server_id WHERE ${where.join(' AND ')}`;
    const grouped = q.group !== '0';
    const pageSize = 5;
    const page = clampInt(q.page, 0, 10000000, 0);
    const key = grouped ? 'b.ip' : 'b.id';
    const total = db.prepare(`SELECT COUNT(DISTINCT ${key}) AS n ${from}`).get(...args).n;
    const current = Math.min(page, Math.max(0, Math.ceil(total / pageSize) - 1));
    const keys = db.prepare(`SELECT ${key} AS k ${from} GROUP BY ${key}
      ORDER BY MAX(b.created_at) DESC, ${key} DESC LIMIT ? OFFSET ?`).all(...args, pageSize, current * pageSize);
    const rows = keys.length ? db.prepare(`SELECT b.*, s.name AS server_name ${from}
      AND ${key} IN (${keys.map(() => '?').join(',')}) ORDER BY b.created_at DESC, ${key} DESC, b.id DESC`)
      .all(...args, ...keys.map(r => r.k)) : [];
    const countries = db.prepare('SELECT DISTINCT country FROM plg_sirena_blocks WHERE active = 1 AND country IS NOT NULL ORDER BY country').all();
    const active = db.prepare('SELECT COUNT(*) AS n FROM plg_sirena_blocks WHERE active = 1').get().n;
    res.json({ blocks: rows, total, page: current, active, countries: countries.map(r => r.country) });
  }));

  router.get('/blocks/history', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const ip = String(req.query.ip || '');
    if (!isIP(ip)) throw new HttpError(400, 'Укажите IP');
    const history = db.prepare(`SELECT h.*, s.name AS server_name FROM plg_sirena_block_history h
      LEFT JOIN servers s ON s.id = h.server_id WHERE h.ip = ? ORDER BY h.id DESC LIMIT 100`).all(ip);
    res.json({ history });
  }));

  router.post('/blocks/check', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const server = loadLocalServer(parseId(req.body?.server_id));
    const data = await ssh.runExclusive(server.id, async () => {
      const out = await runNodeScript(server, { SIRENA_MODE: 'inventory' }, 45000);
      let report;
      try { report = JSON.parse(out); } catch { /* fail closed below */ }
      const chains = report?.chains;
      const backends = ['nftables', 'iptables', 'ip6tables'];
      const available = backends.filter(k => chains?.[k] && typeof chains[k] === 'object' && !Array.isArray(chains[k]));
      if (!available.length) throw new HttpError(502, 'Не удалось прочитать цепочки Сирены');
      const rules = new Map();
      for (const fw of available) {
        for (const [ip, country] of Object.entries(chains[fw])) {
          if (!isIP(ip)) throw new HttpError(502, 'Некорректный ответ ноды');
          rules.set(`${fw} ${ip}`, /^[A-Z]{2}$/.test(country) ? country : null);
        }
      }
      const missing = [], unknown = [];
      let matched = 0;
      const update = db.prepare('UPDATE plg_sirena_blocks SET country = ? WHERE id = ?');
      transaction(() => {
        for (const b of db.prepare('SELECT * FROM plg_sirena_blocks WHERE server_id = ? AND active = 1').all(server.id)) {
          const fw = b.backend === 'iptables' && isIP(b.ip) === 6 ? 'ip6tables' : b.backend;
          const address = isIP(b.ip) === 6 && !b.ip.includes('%') ? new URL(`http://[${b.ip}]/`).hostname.slice(1, -1) : b.ip;
          const key = `${fw} ${address}`;
          if (!available.includes(fw)) unknown.push(key);
          else if (!rules.has(key)) missing.push(key);
          else {
            matched++;
            if (report.geo) update.run(rules.get(key), b.id);
            rules.delete(key);
          }
        }
      });
      const summary = list => ({ count: list.length, items: list.slice(0, 100) });
      return { matched, geo: !!report.geo, available, missing: summary(missing), unknown: summary(unknown), extra: summary([...rules.keys()]) };
    });
    res.json(data);
  }));

  // Each confirmed item is independent so a slow node cannot roll back other successes.
  router.post('/blocks/change', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const { id, action, minutes, ip, server_id, created_at, expires_at } = req.body || {};
    if (!Number.isSafeInteger(id) || !['release', 'set', 'extend'].includes(action) ||
        (action !== 'release' && (!Number.isInteger(minutes) || minutes < (action === 'extend' ? 1 : 0) || minutes > 525600))) {
      throw new HttpError(400, 'Некорректная операция или срок');
    }
    const server = loadLocalServer(parseId(server_id));
    const actor = operatorActor(req);
    await ssh.runExclusive(server.id, async () => {
      const b = db.prepare('SELECT * FROM plg_sirena_blocks WHERE id = ? AND active = 1').get(id);
      if (!b || b.server_id !== server.id || b.ip !== ip || b.created_at !== created_at || b.expires_at !== expires_at) {
        throw new HttpError(409, 'Блокировка изменилась. Обновите список');
      }
      if (action === 'release') return releaseBlock(server, b, actor, 'Снята');
      if (action === 'extend' && !b.expires_at) throw new HttpError(400, 'Блокировка уже бессрочная');
      const base = action === 'extend' ? Math.max(Date.now(), Date.parse(b.expires_at)) : Date.now();
      const until = minutes ? new Date(base + minutes * 60000).toISOString() : null;
      if (b.expires_at && (!until || until > b.expires_at)) {
        const panelIp = await detectPanelClientIp(server);
        if (!panelIp) throw new HttpError(502, 'Не удалось проверить адрес панели');
        if (isProtectedIp(ip, [...getSettings().allowlist_ips, panelIp])) throw new HttpError(400, 'Защищённый адрес');
      }
      transaction(() => {
        db.prepare('UPDATE plg_sirena_blocks SET expires_at = ? WHERE id = ?').run(until, id);
        blockEvent({ ...b, expires_at: until }, 'Изменён срок', actor);
        recordAuditAction(null, actor, 'block_expiry', `${ip} · ${server.name} · ${until || 'навсегда'}`);
      });
    });
    notifyLive();
    res.json({ ok: true });
  }));

  router.get('/blocks', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const where = [];
    const params = [];
    if (req.query.active_only === '1' || req.query.active_only === 'true') {
      where.push('b.active = 1');
    }
    if (req.query.server_id) {
      const sid = Number(req.query.server_id);
      if (Number.isInteger(sid) && sid > 0) {
        where.push('b.server_id = ?');
        params.push(sid);
      }
    }
    const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
    const rows = db.prepare(`
      SELECT b.*, s.name AS server_name
      FROM plg_sirena_blocks b
      LEFT JOIN servers s ON s.id = b.server_id
      ${whereSql}
      ORDER BY b.created_at DESC
    `).all(...params);
    res.json({ blocks: rows });
  }));

  function selectedIds(ids) {
    if (!Array.isArray(ids) || !ids.length || ids.some(id => !Number.isSafeInteger(id) || id <= 0)) {
      throw new HttpError(400, 'Выберите инциденты');
    }
    return [...new Set(ids)];
  }

  const currentBlock = db.prepare(`SELECT * FROM plg_sirena_blocks
    WHERE server_id = ? AND ip = ? AND active = 1 AND (expires_at IS NULL OR expires_at > ?)`);

  // Called under the node lock. Only exact, individually verified receipts count.
  async function blockTargets(server, ips, duration, reason, actor, stillAllowed = null) {
    const panelIp = await detectPanelClientIp(server);
    if (!panelIp) throw new HttpError(502, 'Не удалось проверить адрес панели');
    const allowlist = [...getSettings().allowlist_ips, panelIp];
    if (stillAllowed && !stillAllowed()) throw new HttpError(409, 'Условия изменились до применения');
    const allowed = ips.filter(ip => !isProtectedIp(ip, allowlist));
    const out = allowed.length ? await runNodeScript(server, {
      SIRENA_MODE: 'block', SIRENA_TARGET_IP: allowed.join(' '), SIRENA_AUTOMATIC: stillAllowed ? '1' : undefined,
    }, 30000) : '';
    const receipts = new Set(out.split(/\r?\n/));
    const now = nowIso();
    const requested = duration ? new Date(Date.now() + duration * 60000).toISOString() : null;
    const save = db.prepare(`
      INSERT INTO plg_sirena_blocks (server_id, ip, reason, backend, expires_at, created_at, created_by, active)
      VALUES (?, ?, ?, ?, ?, ?, ?, 1)
      ON CONFLICT(server_id, ip) DO UPDATE SET reason = excluded.reason, backend = excluded.backend,
        expires_at = excluded.expires_at, created_at = excluded.created_at, created_by = excluded.created_by, active = 1
    `);
    const outcomes = new Map();
    for (const ip of ips) {
      if (!allowed.includes(ip)) {
        outcomes.set(ip, { state: 'skipped', error: 'Защищённый адрес или адрес панели' });
        continue;
      }
      const backend = ['nftables', 'iptables'].find(fw => receipts.has(`BLOCKED:${fw}:${ip}`));
      if (!backend) {
        outcomes.set(ip, { state: 'failed', error: 'Нода не подтвердила блокировку' });
        continue;
      }
      const old = currentBlock.get(server.id, ip, now);
      const expires = old && (!old.expires_at || (requested && old.expires_at >= requested)) ? old.expires_at : requested;
      if (!old || old.expires_at !== expires || old.backend !== backend) {
        transaction(() => {
          save.run(server.id, ip, reason, backend, expires, now, actor);
          blockEvent({ server_id: server.id, ip, reason, expires_at: expires }, old ? 'Обновлена' : 'Заблокирован', actor);
        });
      }
      outcomes.set(ip, { state: old ? 'existing' : 'blocked' });
    }
    return outcomes;
  }

  const plans = new Map();
  const eligibleAlert = db.prepare(`
    SELECT * FROM plg_sirena_alerts WHERE id = ? AND rule_id = 'ssh_bruteforce' AND status IN ('open','ack')
  `);
  const linkedLogin = db.prepare(`
    SELECT 1 FROM plg_sirena_events WHERE server_id = ? AND src_ip = ?
      AND event_type = 'ssh_login' AND ts >= ?
    UNION ALL SELECT 1 FROM plg_sirena_alerts WHERE server_id = ? AND src_ip = ?
      AND rule_id = 'ssh_compromise_suspected' AND status NOT IN ('resolved', 'false_positive') LIMIT 1
  `);
  function reviewReason(alert, targetIds, allowlist) {
    if (isProtectedIp(alert.src_ip, allowlist)) return 'Защищённый адрес или белый список';
    const since = new Date(Date.parse(alert.first_seen_at) - 600000).toISOString();
    if (targetIds.some(id => linkedLogin.get(id, alert.src_ip, since, id, alert.src_ip))) {
      return 'Обнаружен успешный вход SSH — нужна ручная проверка';
    }
    return '';
  }

  // Only an open SSH incident with a new agent sample can trigger a live decision.
  const automationById = db.prepare('SELECT * FROM plg_sirena_automation WHERE id = ?');
  const automationNode = db.prepare('SELECT 1 FROM plg_sirena_nodes WHERE server_id = ? AND installed = 1');
  const automationAlert = db.prepare(`SELECT a.* FROM plg_sirena_alerts a
    WHERE a.server_id = ? AND a.rule_id = 'ssh_bruteforce' AND a.status = 'open'
      AND a.is_manual = 0 AND a.sample_event_id = ? AND a.src_ip = ?`);
  const automationCounts = db.prepare(`SELECT server_id, SUM(count) AS hits
    FROM plg_sirena_events WHERE src_ip = ? AND event_type = 'ssh_failed' AND category = 'ssh'
      AND server_id IN (SELECT server_id FROM plg_sirena_nodes WHERE installed = 1)
      AND ts >= ? AND ts <= ? AND (auto_since >= ? OR ? = 1)
    GROUP BY server_id HAVING SUM(count) >= ?`);
  const recentAutomation = db.prepare(`SELECT COUNT(*) AS n FROM plg_sirena_decisions
    WHERE server_id = ? AND ip = ? AND outcome = 'blocked' AND ts >= ?`);
  const automationLimit = db.prepare(`SELECT COUNT(*) AS n FROM plg_sirena_decisions
    WHERE server_id = ? AND outcome IN ('pending','blocked','failed') AND ts >= ?`);
  const automationLog = db.prepare(`INSERT INTO plg_sirena_decisions
    (rule_id, name, server_id, ip, alert_id, hits, minutes, outcome, detail, ts)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);
  const ago = minutes => new Date(Date.now() - minutes * 60000).toISOString();

  function automationRule(input) {
    const { server_id, threshold, window_min, min_nodes, duration_min, repeat_min, limit_hour } = input || {};
    const name = typeof input?.name === 'string' ? sanitizeSingleLine(input.name, 80) : '';
    if (!name || !Number.isSafeInteger(server_id) || server_id < 1 ||
        !Number.isInteger(threshold) || threshold < 5 || threshold > 1000 ||
        ![1, 5, 10].includes(window_min) || ![1, 2, 3].includes(min_nodes) ||
        ![15, 60, 360, 1440].includes(duration_min) ||
        ![15, 60, 360, 1440, 4320, 10080].includes(repeat_min) || repeat_min < duration_min ||
        !Number.isInteger(limit_hour) || limit_hour < 1 || limit_hour > 5) {
      throw new HttpError(400, 'Проверьте ноду, порог, окно, сроки и лимит правила');
    }
    loadLocalServer(server_id);
    if (!automationNode.get(server_id)) throw new HttpError(400, 'Выберите ноду с установленной Сиреной');
    return { name, server_id, threshold, window_min, min_nodes, duration_min, repeat_min, limit_hour };
  }

  function excludedFromAutomation(sid, alert) {
    const sample = db.prepare('SELECT * FROM plg_sirena_events WHERE id = ?').get(alert.sample_event_id);
    return !sample || loadEnabledExclusions().some(ex => exclusionMatches(ex, sid, sample, alert.rule_id) ||
      exclusionMatches(ex, sid, alert, alert.rule_id));
  }

  function automationDecision(rule, alert, preview = false) {
    const ip = alert.src_ip;
    const sid = rule.server_id;
    const windowStart = ago(rule.window_min);
    const since = !preview && rule.started_at > windowStart ? rule.started_at : windowStart;
    const counts = automationCounts.all(ip, since, nowIso(), since, Number(preview), rule.threshold);
    const hits = counts.find(c => c.server_id === sid)?.hits;
    if (!hits || counts.length < rule.min_nodes) return null;
    const minutes = recentAutomation.get(sid, ip, ago(7 * 1440)).n ? rule.repeat_min : rule.duration_min;
    const decision = { ip, alert_id: alert.id, hits, minutes };
    const skip = detail => ({ ...decision, detail });
    if (isProtectedIp(ip, getSettings().allowlist_ips) || ip.includes('%') ||
        (isIP(ip) === 6 && (!/^[23]/i.test(ip) || ip !== new URL(`http://[${ip}]/`).hostname.slice(1, -1)))) {
      return skip('Защищённый адрес или нестандартная запись IP');
    }
    if (db.prepare('SELECT 1 FROM plg_sirena_blocks WHERE server_id = ? AND ip = ? AND active = 1').get(sid, ip)) {
      return skip('Действующая блокировка');
    }
    if (isIpBannedByFail2ban(sid, ip)) return skip('Уже заблокирован Fail2ban');
    if (linkedLogin.get(sid, ip, ago(1440), sid, ip)) return skip('Успешный вход SSH или подозрение на компрометацию');
    if (excludedFromAutomation(sid, alert)) return skip('Исключение или нет исходного события');
    if (db.prepare(`SELECT 1 FROM plg_sirena_block_history WHERE server_id = ? AND ip = ?
        AND action = 'Снята' AND ts >= ?`).get(sid, ip, ago(1440))) return skip('Ручное снятие за последние сутки');
    if (automationLimit.get(sid, ago(60)).n >= rule.limit_hour) return skip('Достигнут часовой лимит ноды');
    return decision;
  }

  function logDecision(rule, d, outcome, detail) {
    return automationLog.run(rule.id, rule.name, rule.server_id, d.ip, d.alert_id, d.hits, d.minutes,
      outcome, detail || '', nowIso()).lastInsertRowid;
  }

  // pullNodeEvents owns the node lock. Run after committing the complete batch, including successful logins.
  async function runAutomation(server, samples, logins) {
    if (!samples.size || migration.isBackgroundPaused()) return;
    const rule = db.prepare("SELECT * FROM plg_sirena_automation WHERE server_id = ? AND mode IN ('simulate','live')").get(server.id);
    if (!rule) return;
    automationRule(rule);
    const first = rule.revision;
    let simulated = db.prepare(`SELECT COUNT(*) AS n FROM plg_sirena_decisions
      WHERE rule_id = ? AND outcome = 'simulated' AND ts >= ? AND ts >= ?`).get(rule.id, rule.started_at, ago(60)).n;
    for (const [ip, sampleId] of samples) {
      if (automationById.get(rule.id)?.revision !== first || migration.isBackgroundPaused()) return;
      const alert = automationAlert.get(server.id, sampleId, ip);
      if (!alert) continue;
      const d = automationDecision(rule, alert);
      if (!d) continue;
      if (logins.has(ip)) d.detail = 'Успешный вход SSH в текущем пакете';
      if (!d.detail && rule.mode === 'simulate' && simulated + automationLimit.get(server.id, ago(60)).n >= rule.limit_hour) {
        d.detail = 'Достигнут часовой лимит ноды';
      }
      if (d.detail || rule.mode === 'simulate') {
        const outcome = d.detail ? 'skipped' : 'simulated';
        if (!db.prepare(`SELECT 1 FROM plg_sirena_decisions WHERE rule_id = ? AND ip = ?
            AND outcome = ? AND detail = ? AND ts >= ?`).get(rule.id, ip, outcome, d.detail || '', ago(rule.window_min))) {
          logDecision(rule, d, outcome, d.detail);
          if (outcome === 'simulated') simulated++;
        }
        continue;
      }
      const decisionId = logDecision(rule, d, 'pending', 'Проверка ноды');
      let outcome = 'failed', detail = '';
      try {
        const result = await blockTargets(server, [ip], d.minutes, `Авто · ${rule.name}`, `sirena-auto:${decisionId}`, () => {
          if (migration.isBackgroundPaused() || automationById.get(rule.id)?.revision !== first ||
              !automationAlert.get(server.id, sampleId, ip) || !automationNode.get(server.id)) return false;
          return !excludedFromAutomation(server.id, alert) && !linkedLogin.get(server.id, ip, ago(1440), server.id, ip);
        });
        const r = result.get(ip);
        outcome = r.state;
        detail = r.error || '';
      } catch (err) {
        detail = sanitizeSingleLine(err?.message || 'Нет подтверждения ноды', 240);
      }
      db.prepare('UPDATE plg_sirena_decisions SET outcome = ?, detail = ? WHERE id = ?').run(outcome, detail, decisionId);
      recordAuditAction(alert.id, 'sirena-auto', 'auto_block', `${rule.name} · ${ip} · ${outcome} · ${d.minutes} мин. ${detail}`);
      if (outcome === 'failed') break;
    }
  }

  router.get('/automation', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const rules = db.prepare('SELECT * FROM plg_sirena_automation ORDER BY id DESC').all();
    const decisions = db.prepare(`SELECT d.*, b.id AS block_id, b.created_at, b.expires_at
      FROM plg_sirena_decisions d LEFT JOIN plg_sirena_blocks b
        ON b.server_id = d.server_id AND b.ip = d.ip AND b.active = 1 AND b.created_by = 'sirena-auto:' || d.id
      ORDER BY d.id DESC LIMIT 50`).all();
    res.json({ rules, decisions });
  }));

  router.post('/automation/preview', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const rule = automationRule(req.body);
    const rows = db.prepare(`SELECT * FROM plg_sirena_alerts WHERE server_id = ? AND rule_id = 'ssh_bruteforce'
      AND status = 'open' AND is_manual = 0 AND src_ip IS NOT NULL AND last_seen_at >= ?
      ORDER BY last_seen_at DESC, id DESC LIMIT 101`).all(rule.server_id, ago(rule.window_min));
    const decisions = rows.slice(0, 100).map(row => automationDecision(rule, row, true)).filter(Boolean);
    let remaining = rule.limit_hour - automationLimit.get(rule.server_id, ago(60)).n;
    for (const d of decisions) {
      if (!d.detail && remaining-- <= 0) d.detail = 'Достигнут часовой лимит ноды';
    }
    res.json({ decisions, truncated: rows.length > 100 });
  }));

  router.post('/automation', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const r = automationRule(req.body);
    if (req.body.id !== undefined) {
      const { id, revision } = req.body;
      const old = Number.isSafeInteger(id) && automationById.get(id);
      if (!old || old.revision !== revision || old.server_id !== r.server_id) {
        throw new HttpError(409, 'Правило изменилось. Обновите список');
      }
      db.prepare(`UPDATE plg_sirena_automation SET name=?, threshold=?, window_min=?, min_nodes=?,
        duration_min=?, repeat_min=?, limit_hour=?, mode='simulate', started_at=?, revision=? WHERE id=?`)
        .run(r.name, r.threshold, r.window_min, r.min_nodes, r.duration_min, r.repeat_min, r.limit_hour, nowIso(), randomUUID(), id);
      recordAuditAction(null, operatorActor(req), 'automation_edit', `${r.name} · нода #${r.server_id} · симуляция`);
      return res.json({ ok: true, id });
    }
    if (db.prepare('SELECT 1 FROM plg_sirena_automation WHERE server_id = ?').get(r.server_id)) {
      throw new HttpError(409, 'Для этой ноды уже есть правило. Удалите его перед заменой');
    }
    const result = db.prepare(`INSERT INTO plg_sirena_automation
      (name, server_id, threshold, window_min, min_nodes, duration_min, repeat_min, limit_hour, mode, started_at, revision)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'simulate', ?, ?)`).run(r.name, r.server_id, r.threshold, r.window_min,
        r.min_nodes, r.duration_min, r.repeat_min, r.limit_hour, nowIso(), randomUUID());
    recordAuditAction(null, operatorActor(req), 'automation_create', `${r.name} · нода #${r.server_id} · симуляция`);
    res.json({ ok: true, id: result.lastInsertRowid });
  }));

  router.post('/automation/mode', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const { id, revision, mode, confirm } = req.body || {};
    if (!Number.isSafeInteger(id) || !['off', 'simulate', 'live', 'delete'].includes(mode)) throw new HttpError(400, 'Неверный режим');
    const r = automationById.get(id);
    if (!r || r.revision !== revision) throw new HttpError(409, 'Правило изменилось. Обновите список');
    if (mode === 'live') {
      if (r.mode !== 'simulate' || confirm !== true) throw new HttpError(400, 'Требуется подтверждение после симуляции');
      automationRule(r);
    }
    if (mode === 'delete') db.prepare('DELETE FROM plg_sirena_automation WHERE id = ?').run(id);
    else db.prepare('UPDATE plg_sirena_automation SET mode = ?, started_at = ?, revision = ? WHERE id = ?')
      .run(mode, nowIso(), randomUUID(), id);
    recordAuditAction(null, operatorActor(req), 'automation_mode', `${r.name} · нода #${r.server_id} · ${mode}`);
    res.json({ ok: true });
  }));

  router.post('/response/ssh-preview', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const actor = req.user?.username || 'admin';
    if (plans.get(actor)?.busy) throw new HttpError(409, 'Дождитесь завершения текущей операции');
    const all = req.body?.all_nodes === true;
    const rows = req.body?.all_open === true
      ? db.prepare("SELECT * FROM plg_sirena_alerts WHERE rule_id = 'ssh_bruteforce' AND status = 'open'").all()
      : selectedIds(req.body?.ids).map(id => eligibleAlert.get(id)).filter(Boolean);
    if (!rows.length) throw new HttpError(409, 'Нет подходящих инцидентов перебора SSH');
    const nodes = db.prepare(`SELECT s.id, s.name FROM servers s JOIN plg_sirena_nodes n ON n.server_id = s.id
      WHERE s.remote_panel_id IS NULL AND n.installed = 1`).all();
    const names = new Map(nodes.map(n => [n.id, n.name]));
    const allowlist = getSettings().allowlist_ips;
    const pairs = new Map();
    const alerts = [];
    const now = nowIso();
    for (const row of rows) {
      const ids = all ? [...names.keys()] : [row.server_id];
      const skip = !names.has(row.server_id) ? 'Агент не установлен' : reviewReason(row, ids, allowlist);
      const targets = [];
      if (!skip) {
        for (const id of ids) {
          const key = `${id}:${row.src_ip}`;
          if (!pairs.has(key)) {
            pairs.set(key, { id, name: names.get(id), ip: row.src_ip, state: 'pending',
              existing: Boolean(currentBlock.get(id, row.src_ip, now)), sources: [] });
          }
          const target = pairs.get(key);
          target.sources.push(row);
          targets.push(target);
        }
      }
      alerts.push({ row, skip, targets });
    }
    const tasks = [...pairs.values()].sort((a, b) => a.id - b.id);
    const token = randomUUID();
    for (const [key, old] of plans) {
      if (old.expires < Date.now() && !old.busy) plans.delete(key);
    }
    plans.set(actor, { token, alerts, tasks, all, expires: Date.now() + 600000 });
    res.json({ token, alerts: alerts.length, ips: new Set(rows.map(a => a.src_ip)).size,
      nodes: new Set(tasks.map(t => t.id)).size, total: tasks.length, existing: tasks.filter(t => t.existing).length,
      skipped: alerts.filter(a => a.skip).map(a => ({ id: a.row.id, ip: a.row.src_ip, reason: a.skip })),
      ids: rows.map(row => row.id) });
  }));

  function finishResponse(plan, actor) {
    const review = [];
    if (!plan.resolve) return review;
    const affected = new Set();
    const allowlist = getSettings().allowlist_ips;
    const now = nowIso();
    transaction(() => {
      for (const item of plan.alerts) {
        const { row, targets } = item;
        if (item.closed) continue;
        const alert = eligibleAlert.get(row.id);
        let reason = item.skip || targets.find(t => t.error)?.error;
        if (!alert) reason = 'Инцидент уже закрыт или удалён';
        if (!reason) reason = reviewReason(row, targets.map(t => t.id), allowlist);
        if (!reason && !targets.every(t => currentBlock.get(t.id, t.ip, now))) reason = 'Блокировка уже снята';
        if (!reason && !plan.resolveExisting && targets.every(t => t.state === 'existing')) {
          reason = 'IP уже был заблокирован ранее — решение оставлено оператору';
        }
        if (reason) {
          review.push({ id: row.id, ip: row.src_ip, reason });
          continue;
        }
        db.prepare("UPDATE plg_sirena_alerts SET status = 'resolved', updated_at = ? WHERE id = ?").run(now, row.id);
        const action = `Блокировка ${row.src_ip} подтверждена на нодах: ${targets.map(t => t.name).join(', ')}. Инцидент закрыт.`;
        db.prepare('INSERT INTO plg_sirena_responses (alert_id, actor, action, created_at) VALUES (?, ?, ?, ?)').run(row.id, actor, action, now);
        recordAuditAction(row.id, actor, 'ssh_response_resolve', action, now);
        affected.add(row.server_id);
        item.closed = true;
      }
      for (const id of affected) refreshNodeCounters(id);
    });
    notifyLive();
    return review;
  }

  // One short request per node batch: progress survives a lost HTTP reply, and
  // a retry never replays successful node/IP pairs.
  router.post('/response/ssh-step', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const actor = req.user?.username || 'admin';
    const plan = plans.get(actor);
    if (!plan || plan.token !== req.body?.token || plan.expires < Date.now()) {
      throw new HttpError(409, 'Предпросмотр устарел. Откройте его заново.');
    }
    if (plan.busy || migration.isBackgroundPaused()) throw new HttpError(409, 'Операция временно недоступна');
    if (plan.duration === undefined) {
      if (![0, 60, 1440, 10080].includes(req.body.duration_min)) throw new HttpError(400, 'Выберите срок блокировки');
      plan.duration = req.body.duration_min;
      plan.resolve = req.body.resolve !== false;
      plan.resolveExisting = req.body.resolve_existing !== false;
    }
    if (req.body.retry === true && plan.review) {
      for (const t of plan.tasks) {
        if (t.state === 'failed') { t.state = 'pending'; delete t.error; }
      }
      plan.review = null;
    }
    plan.busy = true;
    try {
      const pending = plan.tasks.filter(t => t.state === 'pending');
      if (pending.length) {
        const id = pending[0].id;
        const batch = pending.filter(t => t.id === id).slice(0, 32);
        try {
          await ssh.runExclusive(id, async () => {
            const server = loadLocalServer(id);
            if (!db.prepare('SELECT 1 FROM plg_sirena_nodes WHERE server_id = ? AND installed = 1').get(id)) {
              throw new HttpError(409, 'Агент не установлен');
            }
            const allowlist = getSettings().allowlist_ips;
            const ready = batch.filter(t => {
              for (const row of t.sources) {
                if (!eligibleAlert.get(row.id)) t.error = 'Инцидент уже закрыт';
                else t.error ||= reviewReason(row, [row.server_id, id], allowlist);
              }
              if (t.error) t.state = 'skipped';
              return !t.error;
            });
            if (!ready.length) return;
            const result = await blockTargets(server, ready.map(t => t.ip), plan.duration, 'Перебор SSH', actor);
            for (const t of ready) Object.assign(t, result.get(t.ip));
            logEvent('info', `Сирена: ${actor}, подтверждено блокировок: ${ready.filter(t => !t.error).length} из ${ready.length}`, id);
          });
        } catch (err) {
          for (const t of pending) {
            if (t.id === id && t.state === 'pending') {
              t.state = 'failed';
              t.error = sanitizeSingleLine(err.message || 'Нода недоступна');
            }
          }
        }
      }
      plan.expires = Date.now() + 600000;
      const count = state => plan.tasks.filter(t => t.state === state).length;
      const remaining = count('pending');
      if (!remaining && !plan.review) plan.review = finishResponse(plan, actor);
      res.json({ remaining, total: plan.tasks.length, blocked: count('blocked'), existing: count('existing'),
        failed: count('failed'), resolved: plan.alerts.filter(a => a.closed).length, review: plan.review,
        errors: remaining ? [] : plan.tasks.filter(t => t.error).map(t => ({ name: t.name, ip: t.ip, reason: t.error })) });
    } finally {
      plan.busy = false;
    }
  }));

  router.post('/response/block-ip', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const ip = String(req.body?.ip || '').trim();
    if (!isIP(ip)) throw new HttpError(400, 'Укажите корректный IPv4 или IPv6 адрес');
    const settings = getSettings();
    if (isProtectedIp(ip, settings.allowlist_ips)) {
      throw new HttpError(400, 'Нельзя заблокировать непубличный/инфраструктурный IP или адрес из белого списка панели');
    }

    const reason = String(req.body?.reason || 'Ручная блокировка из Сирены').trim().slice(0, 240);
    const durationMin = req.body?.duration_min ? clampInt(req.body.duration_min, 1, 525600, 0) : 0;

    let targets = [];
    if (req.body?.all_nodes) {
      targets = db.prepare(`
        SELECT s.* FROM servers s
        JOIN plg_sirena_nodes n ON n.server_id = s.id
        WHERE n.installed = 1 AND s.remote_panel_id IS NULL
      `).all();
      if (targets.length === 0) throw new HttpError(400, 'Нет нод с установленным агентом Сирена');
    } else {
      const serverId = parseId(req.body?.server_id);
      targets = [loadLocalServer(serverId)];
    }

    const actor = operatorActor(req);
    let blockedNodes = 0;
    const errors = [];
    for (const srv of targets) {
      try {
        const result = await ssh.runExclusive(srv.id, () =>
          blockTargets(srv, [ip], durationMin, reason, actor));
        if (result.get(ip).error) throw new Error(result.get(ip).error);
        blockedNodes++;
        recordAuditAction(null, actor, 'block_ip', `Заблокирован IP ${ip} на ноде «${srv.name}» (${reason})`);
        logEvent('warn', `Сирена: заблокирован IP ${ip} на ноде «${srv.name}» (${reason})`, srv.id);
      } catch (err) {
        errors.push({ server_id: srv.id, name: srv.name, error: err instanceof Error ? err.message : String(err) });
      }
    }

    if (blockedNodes === 0 && errors.length > 0) {
      throw new HttpError(502, errors[0].error);
    }
    notifyLive();
    res.json({ ok: true, blocked_nodes: blockedNodes, errors });
  }));

  router.post('/response/unblock-ip', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const ip = String(req.body?.ip || '').trim();
    if (!isIP(ip)) throw new HttpError(400, 'Укажите корректный IP-адрес');
    const serverId = parseId(req.body?.server_id);
    const server = loadLocalServer(serverId);

    await ssh.runExclusive(server.id, async () => {
      const row = db.prepare('SELECT * FROM plg_sirena_blocks WHERE server_id = ? AND ip = ? AND active = 1').get(server.id, ip);
      if (!row) throw new HttpError(409, 'Активная блокировка не найдена');
      await releaseBlock(server, row, operatorActor(req), 'Снята');
    });
    logEvent('info', `Сирена: разблокирован IP ${ip} на ноде «${server.name}»`, server.id);
    notifyLive();
    res.json({ ok: true });
  }));

  router.post('/response/kill-pid', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const serverId = parseId(req.body?.server_id);
    const pid = Number(req.body?.pid);
    if (!Number.isInteger(pid) || pid <= 1) {
      throw new HttpError(400, 'Некорректный PID процесса');
    }
    const server = loadLocalServer(serverId);
    const output = await ssh.runExclusive(server.id, async () =>
      runNodeScript(server, { SIRENA_MODE: 'kill-pid', SIRENA_TARGET_PID: String(pid) }, 20000)
    );
    const trimmedOut = output.trim();
    const procMatch = trimmedOut.match(/KILLED_PID:\d+:([^:\r\n]*):([^\r\n]*)/);
    const procMeta = procMatch ? ` (${procMatch[1]}, ${procMatch[2]})` : '';
    recordAuditAction(null, operatorActor(req), 'kill_pid', `Завершён процесс PID ${pid}${procMeta} на ноде «${server.name}»`);
    logEvent('warn', `Сирена: завершён процесс PID ${pid}${procMeta} на ноде «${server.name}»`, server.id);
    res.json({ ok: true, output: trimmedOut });
  }));

  router.post('/response/kill-ssh', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const serverId = parseId(req.body?.server_id);
    const srcIp = req.body?.src_ip ? String(req.body.src_ip).trim() : '';
    const username = req.body?.username ? String(req.body.username).trim() : '';
    if (srcIp && !isIP(srcIp)) throw new HttpError(400, 'Некорректный IP-адрес');
    if (username && !/^[a-zA-Z0-9._-]{1,64}$/.test(username)) {
      throw new HttpError(400, 'Некорректное имя пользователя');
    }
    if (!srcIp && !username) {
      throw new HttpError(400, 'Укажите IP или имя пользователя для завершения SSH-сессий');
    }
    const server = loadLocalServer(serverId);
    const output = await ssh.runExclusive(server.id, async () =>
      runNodeScript(server, { SIRENA_MODE: 'kill-ssh', SIRENA_TARGET_IP: srcIp, SIRENA_TARGET_USER: username }, 20000)
    );
    recordAuditAction(null, operatorActor(req), 'kill_ssh', `Завершены SSH-сессии (${srcIp || username}) на ноде «${server.name}»`);
    logEvent('warn', `Сирена: завершены SSH-сессии (${srcIp || username}) на ноде «${server.name}»`, server.id);
    res.json({ ok: true, output: output.trim() });
  }));

  router.get('/settings', asyncHandler(async (req, res) => {
    requireAdmin(req);
    res.json(getSettings());
  }));

  router.put('/settings', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const updated = saveSettings(req.body || {});
    const servers = db.prepare(`
      SELECT s.* FROM servers s JOIN plg_sirena_nodes n ON n.server_id = s.id
      WHERE n.installed = 1 AND s.remote_panel_id IS NULL
    `).all();
    const failed = [];
    for (const server of servers) {
      try {
        await ssh.runExclusive(server.id, async () => {
          const node = db.prepare('SELECT modules_json FROM plg_sirena_nodes WHERE server_id = ? AND installed = 1').get(server.id);
          if (!node) return;
          const config = await agentConfig(server, normalizeModules(parseJsonSafe(node.modules_json, {})));
          const stdout = await runNodeScript(server, { SIRENA_MODE: 'configure' }, 30000, { config });
          if (!readAgentReply(stdout).running) throw new HttpError(502, 'Агент Сирены не запущен');
        });
      } catch (err) {
        failed.push(server.name);
        logEvent('error', `Не удалось применить настройки Сирены на ноде «${server.name}»: ${err.message}`, server.id);
      }
    }
    notifyLive();
    res.json({ ...updated, failed_nodes: failed });
  }));

  router.get('/exclusions', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const rows = db.prepare(`
      SELECT e.*, s.name AS server_name
      FROM plg_sirena_exclusions e
      LEFT JOIN servers s ON s.id = e.server_id
      ORDER BY e.id DESC
    `).all();
    res.json({ exclusions: rows });
  }));

  router.post('/exclusions', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const b = req.body || {};
    const name = String(b.name || '').trim().slice(0, 120) || 'Правило исключения';
    const action = b.action === 'drop_event' ? 'drop_event' : 'suppress_alerts';
    const serverId = b.server_id ? parseId(b.server_id) : null;
    const ruleId = b.rule_id ? String(b.rule_id).trim().slice(0, 64) : null;
    const category = b.category && VALID_CATEGORIES.has(String(b.category)) ? String(b.category) : null;
    const eventType = b.event_type ? String(b.event_type).trim().slice(0, 64) : null;
    const srcIp = b.src_ip ? String(b.src_ip).trim().slice(0, 64) : null;
    if (srcIp && !isIP(srcIp)) throw new HttpError(400, 'Некорректный IP в правиле исключения');
    const username = b.username ? String(b.username).trim().slice(0, 64) : null;
    const processName = b.process_name ? String(b.process_name).trim().slice(0, 120) : null;
    const cmdlineContains = b.cmdline_contains ? String(b.cmdline_contains).trim().slice(0, 240) : null;
    const filePathContains = b.file_path_contains ? String(b.file_path_contains).trim().slice(0, 240) : null;
    const titleContains = b.title_contains ? String(b.title_contains).trim().slice(0, 240) : null;

    if (!ruleId && !category && !eventType && !srcIp && !username && !processName && !cmdlineContains && !filePathContains && !titleContains) {
      throw new HttpError(400, 'Укажите хотя бы один критерий исключения (правило, IP, процесс, путь, команда или текст)');
    }

    const now = nowIso();
    const ins = db.prepare(`
      INSERT INTO plg_sirena_exclusions
        (name, action, server_id, rule_id, category, event_type, src_ip, username, process_name, cmdline_contains, file_path_contains, title_contains, enabled, hit_count, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0, ?)
    `).run(name, action, serverId, ruleId, category, eventType, srcIp, username, processName, cmdlineContains, filePathContains, titleContains, now);

    const created = db.prepare('SELECT * FROM plg_sirena_exclusions WHERE id = ?').get(ins.lastInsertRowid);
    let resolvedAlerts = 0;
    if (b.resolve_matching !== false) {
      const openAlerts = db.prepare("SELECT * FROM plg_sirena_alerts WHERE status NOT IN ('resolved', 'false_positive')").all();
      const affectedServers = new Set();
      for (const a of openAlerts) {
        if (exclusionMatches(created, a.server_id, a, a.rule_id)) {
          db.prepare("UPDATE plg_sirena_alerts SET status = 'resolved', updated_at = ? WHERE id = ?").run(now, a.id);
          recordAuditAction(
            a.id,
            operatorActor(req),
            'exclusion_resolve',
            incidentAuditDetail(a, a.status, 'resolved', `Применено правило исключения «${name}»`),
            now,
          );
          affectedServers.add(a.server_id);
          resolvedAlerts++;
        }
      }
      for (const sid of affectedServers) refreshNodeCounters(sid);
    }

    logEvent('info', `Сирена: добавлено исключение «${name}» (закрыто инцидентов: ${resolvedAlerts})`, serverId || undefined);
    notifyLive();
    res.json({ ok: true, exclusion: created, resolved_alerts: resolvedAlerts });
  }));

  router.patch('/exclusions/:id', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const id = parseId(req.params.id);
    const ex = db.prepare('SELECT * FROM plg_sirena_exclusions WHERE id = ?').get(id);
    if (!ex) throw new HttpError(404, 'Правило исключения не найдено');
    const enabled = req.body?.enabled !== undefined ? (req.body.enabled ? 1 : 0) : ex.enabled;
    const action = req.body?.action === 'drop_event' ? 'drop_event' : (req.body?.action === 'suppress_alerts' ? 'suppress_alerts' : ex.action);
    const name = req.body?.name ? String(req.body.name).trim().slice(0, 120) : ex.name;
    db.prepare('UPDATE plg_sirena_exclusions SET enabled = ?, action = ?, name = ? WHERE id = ?').run(enabled, action, name, id);
    notifyLive();
    res.json({ ok: true, exclusion: db.prepare('SELECT * FROM plg_sirena_exclusions WHERE id = ?').get(id) });
  }));

  router.delete('/exclusions/:id', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const id = parseId(req.params.id);
    const info = db.prepare('DELETE FROM plg_sirena_exclusions WHERE id = ?').run(id);
    if (!info.changes) throw new HttpError(404, 'Правило исключения не найдено');
    notifyLive();
    res.json({ ok: true });
  }));

  // ---- Порты нод (v1.4.0) ----

  function getPanelKnownPorts(serverId) {
    const known = new Set();
    const srv = db.prepare('SELECT * FROM servers WHERE id = ?').get(serverId);
    try {
      if (typeof ctx.getUsedPorts === 'function') {
        const used = ctx.getUsedPorts(srv || { id: serverId });
        if (used instanceof Set) {
          for (const p of used) {
            const numPort = Number(p);
            if (Number.isInteger(numPort) && numPort > 0) {
              known.add(`tcp:${numPort}`);
              known.add(`udp:${numPort}`);
            }
          }
        } else if (Array.isArray(used)) {
          for (const item of used) {
            if (typeof item === 'number') {
              known.add(`tcp:${item}`);
              known.add(`udp:${item}`);
            } else if (item && typeof item === 'object' && item.port) {
              const p = Number(item.port);
              const proto = String(item.protocol || '').toLowerCase();
              if (proto === 'tcp' || proto === 'udp') known.add(`${proto}:${p}`);
              else { known.add(`tcp:${p}`); known.add(`udp:${p}`); }
            }
          }
        } else if (used && typeof used === 'object') {
          for (const proto of ['tcp', 'udp']) {
            if (Array.isArray(used[proto])) {
              for (const p of used[proto]) known.add(`${proto}:${Number(p)}`);
            }
          }
        }
      }
    } catch {
      // не ломаем список портов, если lifecycle API недоступен
    }
    if (srv?.ssh_port) known.add(`tcp:${Number(srv.ssh_port)}`);
    else known.add('tcp:22');
    return known;
  }

  async function scanNodePorts(server) {
    return ssh.runExclusive(server.id, async () => {
      const stdout = await runNodeScript(server, { SIRENA_MODE: 'ports' }, 30000);
      const raw = extractMarked(stdout, PORTS_START, PORTS_END);
      const data = parseJsonSafe(raw, null);
      if (!data || !Array.isArray(data.ports)) {
        throw new HttpError(502, `Некорректный ответ сканирования портов от ноды «${server.name}»`);
      }
      const now = nowIso();
      transaction(() => {
        const existing = new Map(
          db.prepare('SELECT protocol, bind_addr, port, first_seen_at FROM plg_sirena_node_ports WHERE server_id = ?')
            .all(server.id)
            .map((r) => [`${r.protocol}:${r.bind_addr}:${r.port}`, r.first_seen_at])
        );
        db.prepare('DELETE FROM plg_sirena_node_ports WHERE server_id = ?').run(server.id);
        const ins = db.prepare(`
          INSERT INTO plg_sirena_node_ports
            (server_id, protocol, bind_addr, port, pid, process_name, cmdline, docker_container, external, first_seen_at, last_seen_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `);
        const seen = new Set();
        for (const p of data.ports) {
          const proto = p?.protocol === 'udp' ? 'udp' : 'tcp';
          const port = Number(p?.port);
          if (!Number.isInteger(port) || port < 1 || port > 65535) continue;
          const bindAddr = sanitizeSingleLine(p?.bind_addr || '*', 80) || '*';
          const key = `${proto}:${bindAddr}:${port}`;
          if (seen.has(key)) continue;
          seen.add(key);
          const pid = Number.isInteger(Number(p?.pid)) && Number(p.pid) > 0 ? Number(p.pid) : null;
          ins.run(
            server.id,
            proto,
            bindAddr,
            port,
            pid,
            sanitizeSingleLine(p?.process_name || '', 120),
            sanitizeSingleLine(p?.cmdline || '', 260),
            sanitizeSingleLine(p?.docker_container || '', 120),
            p?.external ? 1 : 0,
            existing.get(key) || now,
            now,
          );
        }
      });
      return { server_id: server.id, count: data.ports.length, scanned_at: now };
    });
  }

  router.get('/ports', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const serverId = req.query.server_id ? Number(req.query.server_id) : null;
    const protocol = ['tcp', 'udp'].includes(String(req.query.protocol || '')) ? String(req.query.protocol) : null;
    const classificationFilter = String(req.query.classification || '');
    const q = String(req.query.q || '').trim().toLowerCase();

    const where = [];
    const params = [];
    if (serverId && Number.isInteger(serverId) && serverId > 0) {
      where.push('p.server_id = ?');
      params.push(serverId);
    }
    if (protocol) {
      where.push('p.protocol = ?');
      params.push(protocol);
    }
    const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
    const rows = db.prepare(`
      SELECT p.*, s.name AS server_name, s.host AS server_host
      FROM plg_sirena_node_ports p
      LEFT JOIN servers s ON s.id = p.server_id
      ${whereSql}
      ORDER BY p.external DESC, p.port ASC, p.server_id ASC
    `).all(...params);

    const baselines = db.prepare('SELECT * FROM plg_sirena_port_baselines').all();
    const baselineMap = new Map(baselines.map((b) => [`${b.server_id}:${b.protocol}:${b.port}`, b]));
    const knownByServer = new Map();

    const enriched = rows.map((r) => {
      if (!knownByServer.has(r.server_id)) knownByServer.set(r.server_id, getPanelKnownPorts(r.server_id));
      const known = knownByServer.get(r.server_id);
      const bKey = `${r.server_id}:${r.protocol}:${r.port}`;
      const baseline = baselineMap.get(bKey) || null;
      let classification = 'local';
      if (baseline) classification = 'baseline';
      else if (known.has(`${r.protocol}:${r.port}`)) classification = 'panel';
      else if (r.external) classification = 'unexpected';
      return {
        ...r,
        external: Boolean(r.external),
        classification,
        baseline_id: baseline?.id || null,
        baseline_comment: baseline?.comment || '',
      };
    });

    const summary = {
      total: enriched.length,
      external: enriched.filter((r) => r.external).length,
      unexpected: enriched.filter((r) => r.classification === 'unexpected').length,
      panel: enriched.filter((r) => r.classification === 'panel').length,
      baseline: enriched.filter((r) => r.classification === 'baseline').length,
    };

    const filtered = enriched.filter((r) => {
      if (classificationFilter && r.classification !== classificationFilter) return false;
      if (q) {
        const hay = `${r.port} ${r.protocol} ${r.bind_addr} ${r.process_name} ${r.cmdline} ${r.docker_container} ${r.server_name || ''} ${r.baseline_comment}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    res.json({ ports: filtered, summary, baselines });
  }));

  router.post('/ports/scan', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const servers = db.prepare('SELECT * FROM servers WHERE remote_panel_id IS NULL ORDER BY id ASC').all();
    const results = [];
    const errors = [];
    for (const s of servers) {
      try {
        results.push(await scanNodePorts(s));
      } catch (err) {
        errors.push({ server_id: s.id, name: s.name, error: err instanceof Error ? err.message : String(err) });
      }
    }
    notifyLive();
    res.json({ ok: true, scanned: results.length, results, errors });
  }));

  router.post('/nodes/:id/ports/scan', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const server = loadLocalServer(parseId(req.params.id));
    const result = await scanNodePorts(server);
    notifyLive();
    res.json({ ok: true, ...result });
  }));

  router.post('/ports/baseline', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const b = req.body || {};
    const serverId = parseId(b.server_id);
    loadLocalServer(serverId);
    const protocol = b.protocol === 'udp' ? 'udp' : 'tcp';
    const port = Number(b.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new HttpError(400, 'Некорректный номер порта');
    }
    const processName = sanitizeSingleLine(b.process_name || '', 120);
    const comment = sanitizeSingleLine(b.comment || '', 240);
    const now = nowIso();
    const actor = operatorActor(req);
    db.prepare(`
      INSERT INTO plg_sirena_port_baselines (server_id, protocol, port, process_name, comment, created_by, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(server_id, protocol, port) DO UPDATE SET
        process_name = excluded.process_name,
        comment = excluded.comment,
        created_by = excluded.created_by
    `).run(serverId, protocol, port, processName, comment, actor, now);
    const row = db.prepare('SELECT * FROM plg_sirena_port_baselines WHERE server_id = ? AND protocol = ? AND port = ?').get(serverId, protocol, port);
    recordAuditAction(null, actor, 'port_baseline_add', `Одобрен порт ${protocol.toUpperCase()}/${port} на ноде #${serverId}${comment ? `: ${comment}` : ''}`, now);
    notifyLive();
    res.json({ ok: true, baseline: row });
  }));

  router.delete('/ports/baseline/:id', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const id = parseId(req.params.id);
    const existing = db.prepare('SELECT * FROM plg_sirena_port_baselines WHERE id = ?').get(id);
    if (!existing) throw new HttpError(404, 'Запись baseline не найдена');
    db.prepare('DELETE FROM plg_sirena_port_baselines WHERE id = ?').run(id);
    recordAuditAction(null, operatorActor(req), 'port_baseline_remove', `Снято одобрение порта ${existing.protocol.toUpperCase()}/${existing.port} на ноде #${existing.server_id}`);
    notifyLive();
    res.json({ ok: true });
  }));

  // ---- Опциональный Fail2ban на нодах (v1.4.0) ----

  function saveFail2banSnapshot(serverId, data, error = null) {
    const now = nowIso();
    if (error) {
      db.prepare(`
        INSERT INTO plg_sirena_node_fail2ban (server_id, installed, running, version, config_json, jails_json, last_checked_at, last_error)
        VALUES (?, 0, 0, '', '{}', '[]', ?, ?)
        ON CONFLICT(server_id) DO UPDATE SET last_checked_at = excluded.last_checked_at, last_error = excluded.last_error
      `).run(serverId, now, sanitizeSingleLine(error, 300));
      return;
    }
    db.prepare(`
      INSERT INTO plg_sirena_node_fail2ban (server_id, installed, running, version, config_json, jails_json, last_checked_at, last_error)
      VALUES (?, ?, ?, ?, ?, ?, ?, NULL)
      ON CONFLICT(server_id) DO UPDATE SET
        installed = excluded.installed,
        running = excluded.running,
        version = excluded.version,
        config_json = excluded.config_json,
        jails_json = excluded.jails_json,
        last_checked_at = excluded.last_checked_at,
        last_error = NULL
    `).run(
      serverId,
      data.installed ? 1 : 0,
      data.running ? 1 : 0,
      sanitizeSingleLine(data.version || '', 80),
      JSON.stringify(data.config || {}),
      JSON.stringify(Array.isArray(data.jails) ? data.jails : []),
      now,
    );
  }

  function parseFail2banReply(stdout, serverName) {
    const raw = extractMarked(stdout, FAIL2BAN_START, FAIL2BAN_END);
    const data = parseJsonSafe(raw, null);
    if (!data || typeof data.installed !== 'boolean') {
      throw new HttpError(502, `Некорректный ответ Fail2ban от ноды «${serverName}»`);
    }
    return data;
  }

  router.get('/fail2ban', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const servers = db.prepare('SELECT id, name, host, status AS server_status FROM servers WHERE remote_panel_id IS NULL ORDER BY id ASC').all();
    const states = new Map(db.prepare('SELECT * FROM plg_sirena_node_fail2ban').all().map((r) => [r.server_id, r]));
    const items = servers.map((s) => {
      const st = states.get(s.id);
      const jails = parseJsonSafe(st?.jails_json || '[]', []);
      const bannedTotal = jails.reduce((acc, j) => acc + (Array.isArray(j.banned_ips) ? j.banned_ips.length : Number(j.currently_banned || 0)), 0);
      return {
        server_id: s.id,
        name: s.name,
        host: s.host,
        server_status: s.server_status,
        installed: Boolean(st?.installed),
        running: Boolean(st?.running),
        version: st?.version || '',
        config: parseJsonSafe(st?.config_json || '{}', {}),
        jails,
        banned_total: bannedTotal,
        last_checked_at: st?.last_checked_at || null,
        last_error: st?.last_error || null,
      };
    });
    res.json({ nodes: items });
  }));

  router.post('/nodes/:id/fail2ban/refresh', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const server = loadLocalServer(parseId(req.params.id));
    const data = await ssh.runExclusive(server.id, async () => {
      try {
        const stdout = await runNodeScript(server, { SIRENA_MODE: 'fail2ban-status' }, 30000);
        const parsed = parseFail2banReply(stdout, server.name);
        saveFail2banSnapshot(server.id, parsed);
        return parsed;
      } catch (err) {
        saveFail2banSnapshot(server.id, null, err instanceof Error ? err.message : String(err));
        throw err;
      }
    });
    notifyLive();
    res.json({ ok: true, fail2ban: data });
  }));

  router.post('/nodes/:id/fail2ban/configure', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const server = loadLocalServer(parseId(req.params.id));
    const b = req.body || {};
    const settings = getSettings();
    const panelIp = await detectPanelClientIp(server);
    const extraIgnore = Array.isArray(b.ignoreip) ? b.ignoreip.map((x) => String(x || '').trim()).filter((x) => isIP(x)) : [];
    const ignoreip = [...new Set([...settings.allowlist_ips, ...(panelIp ? [panelIp] : []), ...extraIgnore])];
    const banaction = ['nftables-multiport', 'iptables-multiport', 'ufw'].includes(String(b.banaction || ''))
      ? String(b.banaction)
      : '';
    const sshPort = Number.isInteger(Number(server.ssh_port)) && Number(server.ssh_port) > 0 ? Number(server.ssh_port) : 22;
    const payload = {
      bantime: clampInt(b.bantime, 60, 2592000, 3600),
      findtime: clampInt(b.findtime, 60, 86400, 600),
      maxretry: clampInt(b.maxretry, 2, 50, 5),
      bantime_increment: b.bantime_increment !== false,
      banaction,
      ignoreip,
      sshd_enabled: b.sshd_enabled !== false,
      sshd_port: clampInt(b.sshd_port, 1, 65535, sshPort),
      recidive_enabled: Boolean(b.recidive_enabled),
      nginx_enabled: Boolean(b.nginx_enabled),
    };
    const data = await ssh.runExclusive(server.id, async () => {
      const stdout = await runNodeScript(server, { SIRENA_MODE: 'fail2ban-install' }, 180000, payload);
      const parsed = parseFail2banReply(stdout, server.name);
      saveFail2banSnapshot(server.id, parsed);
      return parsed;
    });
    recordAuditAction(null, operatorActor(req), 'fail2ban_configure', `Настроен Fail2ban на ноде «${server.name}» (maxretry=${payload.maxretry}, bantime=${payload.bantime}s)`);
    logEvent('info', `Сирена: настроен Fail2ban на ноде «${server.name}»`, server.id);
    notifyLive();
    res.json({ ok: true, fail2ban: data });
  }));

  router.post('/nodes/:id/fail2ban/unban', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const server = loadLocalServer(parseId(req.params.id));
    const jail = String(req.body?.jail || '').trim();
    const ip = String(req.body?.ip || '').trim();
    if (!/^[a-z0-9_-]{1,40}$/i.test(jail)) throw new HttpError(400, 'Некорректное имя jail');
    if (!isIP(ip)) throw new HttpError(400, 'Некорректный IP-адрес');
    const data = await ssh.runExclusive(server.id, async () => {
      const stdout = await runNodeScript(server, {
        SIRENA_MODE: 'fail2ban-unban',
        SIRENA_F2B_JAIL: jail,
        SIRENA_TARGET_IP: ip,
      }, 30000);
      const parsed = parseFail2banReply(stdout, server.name);
      saveFail2banSnapshot(server.id, parsed);
      return parsed;
    });
    recordAuditAction(null, operatorActor(req), 'fail2ban_unban', `Снят бан Fail2ban для ${ip} в jail ${jail} на ноде «${server.name}»`);
    notifyLive();
    res.json({ ok: true, fail2ban: data });
  }));

  router.post('/nodes/:id/fail2ban/remove', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const server = loadLocalServer(parseId(req.params.id));
    const stopService = req.body?.stop_service ? '1' : '0';
    const data = await ssh.runExclusive(server.id, async () => {
      const stdout = await runNodeScript(server, {
        SIRENA_MODE: 'fail2ban-remove',
        SIRENA_F2B_STOP: stopService,
      }, 30000);
      const parsed = parseFail2banReply(stdout, server.name);
      saveFail2banSnapshot(server.id, parsed);
      return parsed;
    });
    recordAuditAction(null, operatorActor(req), 'fail2ban_remove', `Удалён конфиг Fail2ban Сирены на ноде «${server.name}»`);
    notifyLive();
    res.json({ ok: true, fail2ban: data });
  }));

  // ---- Аудит гигиены безопасности нод (Hardening Score) ----

  async function scanNodeHygiene(server, schedule = null) {
    const result = await ssh.runExclusive(server.id, async () => {
      // До выхода из очереди перенос может приостановить опрос, а оператор — изменить расписание.
      if (schedule && (migration.isBackgroundPaused() ||
          !db.prepare('UPDATE plg_sirena_audit_policy SET next_at=? WHERE server_id=? AND next_at=? AND hours=?')
            .run(schedule.next, server.id, schedule.due, schedule.hours).changes)) return null;
      const stdout = await runNodeScript(server, { SIRENA_MODE: 'hygiene' }, 45000);
      const data = parseJsonSafe(extractMarked(stdout, HYGIENE_START, HYGIENE_END), null);
      if (!Number.isInteger(data?.score) || !Number.isInteger(data.max_score) || data.score < 0 ||
          data.score > data.max_score || data.max_score < 1 || data.max_score > 1000 ||
          !Array.isArray(data.checks) || !data.checks.length || data.checks.length > 100 ||
          !data.checks.every(c => c && typeof c.title === 'string' && ['pass','warn','fail'].includes(c.status))) {
        throw new HttpError(502, `Некорректный ответ аудита безопасности от ноды «${server.name}»`);
      }
      const now = nowIso();
      const { score, max_score, checks } = data;
      const normalized = Math.round(score * 100 / max_score);
      const previous = db.prepare('SELECT * FROM plg_sirena_node_hygiene WHERE server_id=?').get(server.id);
      const baseline = {
        ...db.prepare('SELECT * FROM plg_sirena_audit_baseline WHERE server_id=?').get(server.id),
        ...db.prepare('SELECT * FROM plg_sirena_collector_baseline WHERE server_id=?').get(server.id),
      };
      const policy = db.prepare('SELECT * FROM plg_sirena_audit_policy WHERE server_id=?').get(server.id);
      const delta = previous?.max_score > 0 ? normalized - Math.round(previous.score * 100 / previous.max_score) : null;
      const changes = [];
      const hashes = {};
      for (const [key,label] of [['ssh','SSH'],['firewall','Firewall'],['collector','Настройки Сирены'],['unit','Служба Сирены']]) {
        const value = data.snapshots?.[key];
        hashes[key] = typeof value === 'string' && /^[a-f0-9]{64}$/.test(value) ? value : null;
        if (baseline?.[key] && hashes[key] && baseline[key] !== hashes[key]) changes.push(label + ' · изменена конфигурация');
      }
      const users = data.snapshots?.users;
      const validUsers = Array.isArray(users) && users.length > 0 && users.length <= 8192 &&
        users.every(u => typeof u === 'string' && u.length > 0 && u.length <= 128);
      if (validUsers && baseline?.users_json) {
        const old = new Set(parseJsonSafe(baseline.users_json, []));
        const added = users.filter(u => !old.has(u));
        if (added.length) changes.push('Новые локальные учётные записи · ' + added.slice(0, 10).join(', ') +
          (added.length > 10 ? ' и ещё ' + (added.length - 10) : ''));
      }
      const priorChecks = parseJsonSafe(previous?.checks_json,[]);
      for (const item of checks.filter(c => ['sirena_permissions','sirena_service','sirena_integrity','auditd_service','privileged_accounts','protected_hardlinks','protected_symlinks'].includes(c.id))) {
        const last = Array.isArray(priorChecks) && priorChecks.find(c => c?.id === item.id);
        if (last?.status !== item.status && (last || item.status !== 'pass')) {
          changes.push(sanitizeSingleLine(item.title,80) + ' · ' + (item.status === 'pass' ? 'восстановлено' : 'требуется проверка'));
        }
      }
      const source = schedule ? 'scheduled' : 'manual';
      const shouldNotify = policy?.drop_points > 0 && delta !== null && -delta >= policy.drop_points;
      let id;
      transaction(() => {
        db.prepare(`INSERT INTO plg_sirena_node_hygiene(server_id,score,max_score,checks_json,checked_at)
          VALUES(?,?,?,?,?) ON CONFLICT(server_id) DO UPDATE SET score=excluded.score,max_score=excluded.max_score,
          checks_json=excluded.checks_json,checked_at=excluded.checked_at`).run(server.id,score,max_score,JSON.stringify(checks),now);
        db.prepare(`INSERT INTO plg_sirena_audit_baseline(server_id,ssh,firewall,users_json) VALUES(?,?,?,?)
          ON CONFLICT(server_id) DO UPDATE SET ssh=COALESCE(excluded.ssh,ssh),firewall=COALESCE(excluded.firewall,firewall),
            users_json=COALESCE(excluded.users_json,users_json)`)
          .run(server.id,hashes.ssh,hashes.firewall,validUsers ? JSON.stringify(users) : null);
        db.prepare(`INSERT INTO plg_sirena_collector_baseline(server_id,collector,unit) VALUES(?,?,?)
          ON CONFLICT(server_id) DO UPDATE SET collector=COALESCE(excluded.collector,collector),unit=COALESCE(excluded.unit,unit)`)
          .run(server.id,hashes.collector,hashes.unit);
        id = db.prepare(`INSERT INTO plg_sirena_audit_history
          (server_id,score,checked_at,delta,changes_json,source,delivery) VALUES(?,?,?,?,?,?,?)`)
          .run(server.id,normalized,now,delta,JSON.stringify(changes),source,shouldNotify ? 'pending' : null).lastInsertRowid;
        db.prepare('UPDATE plg_sirena_audit_policy SET error=0 WHERE server_id=?').run(server.id);
        if (delta < 0 || changes.length) recordAuditAction(null, 'sirena', 'audit_change',
          `${server.name} · ${normalized}/100 · ${changes.join(', ')}`);
      });
      return { id, shouldNotify, server_id: server.id, score, max_score, checks, checked_at: now, changes, delta, normalized };
    });
    if (result?.shouldNotify) {
      let sent = false;
      try {
        sent = !migration.isBackgroundPaused() && await telegram.notify(
          `Сирена · снижение оценки\n${sanitizeSingleLine(server.name,80)} · ${result.normalized - result.delta} → ${result.normalized} из 100`) === true;
      } catch { /* Delivery status is recorded below. */ }
      db.prepare('UPDATE plg_sirena_audit_history SET delivery=? WHERE id=?').run(sent ? 'sent' : 'failed',result.id);
    }
    return result;
  }

  router.get('/hygiene', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const servers = db.prepare('SELECT id, name, host, status AS server_status FROM servers WHERE remote_panel_id IS NULL ORDER BY id ASC').all();
    const rows = new Map(db.prepare('SELECT * FROM plg_sirena_node_hygiene').all().map((r) => [r.server_id, r]));
    res.json({
      nodes: servers.map((s) => {
        const h = rows.get(s.id);
        return {
          server_id: s.id,
          name: s.name,
          host: s.host,
          server_status: s.server_status,
          score: h ? Number(h.score) : null,
          max_score: h ? Number(h.max_score) : 100,
          checks: h ? parseJsonSafe(h.checks_json, []) : [],
          checked_at: h?.checked_at || null,
        };
      }),
    });
  }));

  router.post('/nodes/:id/hygiene/scan', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const server = loadLocalServer(parseId(req.params.id));
    const result = await scanNodeHygiene(server);
    notifyLive();
    res.json({ ok: true, ...result });
  }));

  router.post('/hygiene/scan', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const servers = db.prepare('SELECT * FROM servers WHERE remote_panel_id IS NULL ORDER BY id ASC').all();
    const results = [];
    const errors = [];
    for (const s of servers) {
      try {
        results.push(await scanNodeHygiene(s));
      } catch (err) {
        errors.push({ server_id: s.id, name: s.name, error: err instanceof Error ? err.message : String(err) });
      }
    }
    notifyLive();
    res.json({ ok: true, results, errors });
  }));

  // ---- Активное расследование инцидентов (Case Management, v1.4.0) ----

  function buildCasePayload(alertId) {
    const alert = db.prepare(`
      SELECT a.*, s.name AS server_name, s.host AS server_host
      FROM plg_sirena_alerts a
      LEFT JOIN servers s ON s.id = a.server_id
      WHERE a.id = ?
    `).get(alertId);
    if (!alert) throw new HttpError(404, 'Инцидент не найден');

    const linkedEvents = db.prepare(`
      SELECT e.*, s.name AS server_name, ae.link_source, ae.linked_at, ae.note AS link_note
      FROM plg_sirena_alert_events ae
      JOIN plg_sirena_events e ON e.id = ae.event_id
      LEFT JOIN servers s ON s.id = e.server_id
      WHERE ae.alert_id = ?
      ORDER BY e.ts DESC, e.id DESC
      LIMIT 300
    `).all(alertId).map((e) => ({
      ...e,
      details: parseJsonSafe(e.details_json || '{}', {}),
    }));

    // Если sample_event_id есть, но не попал в alert_events (старые данные) — подтянем
    if (alert.sample_event_id && !linkedEvents.some((e) => e.id === alert.sample_event_id)) {
      const sample = db.prepare(`
        SELECT e.*, s.name AS server_name
        FROM plg_sirena_events e
        LEFT JOIN servers s ON s.id = e.server_id
        WHERE e.id = ?
      `).get(alert.sample_event_id);
      if (sample) {
        linkedEvents.push({
          ...sample,
          details: parseJsonSafe(sample.details_json || '{}', {}),
          link_source: 'auto',
          linked_at: alert.first_seen_at,
          link_note: '',
        });
      }
    }

    const notes = db.prepare('SELECT * FROM plg_sirena_alert_notes WHERE alert_id = ? ORDER BY created_at DESC, id DESC').all(alertId);
    const responses = db.prepare('SELECT * FROM plg_sirena_responses WHERE alert_id = ? ORDER BY created_at DESC, id DESC').all(alertId);
    const audit = db.prepare('SELECT * FROM plg_sirena_audit_actions WHERE alert_id = ? ORDER BY created_at DESC, id DESC LIMIT 100').all(alertId);

    const activeBlock = db.prepare('SELECT 1 FROM plg_sirena_blocks WHERE active = 1 AND server_id = ? AND ip = ?');

    // Агрегация IOC из карточки и всех привязанных событий
    const ips = new Set();
    const users = new Set();
    const processes = new Set();
    const files = new Set();
    const nodeMap = new Map();
    if (alert.server_id) nodeMap.set(alert.server_id, alert.server_name || `#${alert.server_id}`);
    if (alert.src_ip) ips.add(alert.src_ip);
    if (alert.username) users.add(alert.username);
    if (alert.process_name) processes.add(alert.process_name);
    for (const ev of linkedEvents) {
      if (ev.server_id) nodeMap.set(ev.server_id, ev.server_name || `#${ev.server_id}`);
      if (ev.src_ip) ips.add(ev.src_ip);
      if (ev.username) users.add(ev.username);
      if (ev.process_name) processes.add(ev.process_name);
      if (ev.file_path) files.add(ev.file_path);
    }

    const iocs = {
      ips: [...ips].map((ip) => ({ ip, blocked_on_node: Boolean(activeBlock.get(alert.server_id, ip)) })),
      nodes: [...nodeMap.entries()].map(([server_id, name]) => ({ server_id, name })),
      users: [...users],
      processes: [...processes],
      files: [...files].slice(0, 30),
    };

    // Единая хронология (события + заметки/triage + реагирование + аудит)
    const timeline = [
      ...linkedEvents.map((e) => ({
        ts: e.ts,
        kind: 'event',
        id: e.id,
        title: e.title,
        summary: e.summary,
        severity: e.severity,
        category: e.category,
        server_name: e.server_name,
        src_ip: e.src_ip,
        link_source: e.link_source,
      })),
      ...notes.map((n) => ({
        ts: n.created_at,
        kind: n.kind === 'triage' ? 'triage' : 'note',
        id: n.id,
        actor: n.actor,
        title: n.title || (n.kind === 'triage' ? 'Снапшот Triage' : 'Заметка аналитика'),
        summary: n.content,
      })),
      ...responses.map((r) => ({
        ts: r.created_at,
        kind: 'response',
        id: r.id,
        actor: r.actor,
        title: r.action,
        summary: '',
      })),
      ...audit.map((a) => ({
        ts: a.created_at,
        kind: 'audit',
        id: a.id,
        actor: a.actor,
        title: a.action,
        summary: a.detail,
      })),
    ].sort((a, b) => String(b.ts || '').localeCompare(String(a.ts || '')));

    // Умные подсказки связанных событий (не привязаны ещё, совпадают по IP/пользователю/ноде ±1ч)
    const linkedIds = new Set(linkedEvents.map((e) => e.id));
    const sugConds = [];
    const sugParams = [];
    if (alert.src_ip) {
      sugConds.push('e.src_ip = ?');
      sugParams.push(alert.src_ip);
    }
    if (alert.username) {
      sugConds.push('(e.server_id = ? AND e.username = ?)');
      sugParams.push(alert.server_id, alert.username);
    }
    const baseTime = Date.parse(alert.last_seen_at || alert.first_seen_at || nowIso()) || Date.now();
    const fromIso = new Date(baseTime - 3600 * 1000).toISOString();
    const toIso = new Date(baseTime + 3600 * 1000).toISOString();
    sugConds.push('(e.server_id = ? AND e.ts >= ? AND e.ts <= ?)');
    sugParams.push(alert.server_id, fromIso, toIso);

    const suggestedEvents = db.prepare(`
      SELECT e.id, e.server_id, s.name AS server_name, e.ts, e.category, e.event_type, e.severity, e.title, e.summary, e.src_ip, e.username, e.process_name
      FROM plg_sirena_events e
      LEFT JOIN servers s ON s.id = e.server_id
      WHERE (${sugConds.join(' OR ')})
      ORDER BY e.ts DESC, e.id DESC
      LIMIT 40
    `).all(...sugParams).filter((e) => !linkedIds.has(e.id)).slice(0, 20);

    return {
      alert: {
        ...alert,
        is_manual: Boolean(alert.is_manual),
        tags: parseJsonSafe(alert.tags_json || '[]', []),
        is_blocked: Boolean(alert.src_ip && activeBlock.get(alert.server_id, alert.src_ip)),
      },
      iocs,
      events: linkedEvents,
      notes,
      responses,
      audit,
      timeline,
      suggested_events: suggestedEvents,
    };
  }

  router.post('/alerts', asyncHandler(async (req, res) => {
    requireOperator(req);
    const b = req.body || {};
    const serverId = parseId(b.server_id);
    const server = loadLocalServer(serverId);
    const title = sanitizeSingleLine(b.title || '', 200);
    if (!title) throw new HttpError(400, 'Укажите заголовок инцидента');
    const severity = VALID_SEVERITIES.has(String(b.severity || '')) ? String(b.severity) : 'medium';
    const status = VALID_ALERT_STATUSES.has(String(b.status || '')) ? String(b.status) : 'investigating';
    const srcIp = b.src_ip ? String(b.src_ip).trim() : null;
    if (srcIp && !isIP(srcIp)) throw new HttpError(400, 'Некорректный IP-адрес');
    const description = String(b.description || '').slice(0, 2000);
    const hypothesis = String(b.hypothesis || '').slice(0, 2000);
    const username = b.username ? sanitizeSingleLine(b.username, 64) : null;
    const processName = b.process_name ? sanitizeSingleLine(b.process_name, 120) : null;
    const pid = Number.isInteger(Number(b.pid)) && Number(b.pid) > 0 ? Number(b.pid) : null;
    const tags = Array.isArray(b.tags)
      ? [...new Set(b.tags.map((t) => sanitizeSingleLine(t, 32)).filter(Boolean))].slice(0, 12)
      : [];
    const eventIds = Array.isArray(b.event_ids)
      ? [...new Set(b.event_ids.map((x) => Number(x)).filter((x) => Number.isInteger(x) && x > 0))].slice(0, 100)
      : [];

    const now = nowIso();
    const actor = operatorActor(req);
    let alertId;
    transaction(() => {
      const ins = db.prepare(`
        INSERT INTO plg_sirena_alerts
          (server_id, rule_id, fingerprint, severity, status, title, description, src_ip, username, pid, process_name, event_count, sample_event_id, first_seen_at, last_seen_at, updated_at, is_manual, hypothesis, resolution_note, tags_json)
        VALUES (?, 'manual_case', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, '', ?)
      `).run(
        server.id,
        `manual:${randomUUID()}`,
        severity,
        status,
        title,
        description,
        srcIp,
        username,
        pid,
        processName,
        Math.max(1, eventIds.length),
        eventIds[0] || null,
        now,
        now,
        now,
        hypothesis,
        JSON.stringify(tags),
      );
      alertId = Number(ins.lastInsertRowid);
      const linkStmt = db.prepare(`
        INSERT OR IGNORE INTO plg_sirena_alert_events (alert_id, event_id, link_source, linked_at, note)
        VALUES (?, ?, 'manual', ?, '')
      `);
      for (const eid of eventIds) {
        if (db.prepare('SELECT 1 FROM plg_sirena_events WHERE id = ?').get(eid)) {
          linkStmt.run(alertId, eid, now);
          syncEventIncidentTags(eid);
        }
      }
      recordAuditAction(alertId, actor, 'case_created', `Создано расследование #${alertId} «${title}» на ноде «${server.name}»`, now);
    });
    refreshNodeCounters(server.id);
    notifyLive();
    res.json({ ok: true, ...buildCasePayload(alertId) });
  }));

  router.get('/alerts/:id', asyncHandler(async (req, res) => {
    requireOperator(req);
    const id = parseId(req.params.id);
    res.json(buildCasePayload(id));
  }));

  router.post('/alerts/:id/events', asyncHandler(async (req, res) => {
    requireOperator(req);
    const alertId = parseId(req.params.id);
    const alert = db.prepare('SELECT * FROM plg_sirena_alerts WHERE id = ?').get(alertId);
    if (!alert) throw new HttpError(404, 'Инцидент не найден');
    const ids = Array.isArray(req.body?.event_ids)
      ? [...new Set(req.body.event_ids.map((x) => Number(x)).filter((x) => Number.isInteger(x) && x > 0))].slice(0, 100)
      : [];
    if (!ids.length) throw new HttpError(400, 'Укажите хотя бы одно событие для привязки');
    const note = sanitizeSingleLine(req.body?.note || '', 240);
    const now = nowIso();
    let linked = 0;
    transaction(() => {
      const stmt = db.prepare(`
        INSERT OR IGNORE INTO plg_sirena_alert_events (alert_id, event_id, link_source, linked_at, note)
        VALUES (?, ?, 'manual', ?, ?)
      `);
      for (const eid of ids) {
        if (!db.prepare('SELECT 1 FROM plg_sirena_events WHERE id = ?').get(eid)) continue;
        const info = stmt.run(alertId, eid, now, note);
        if (info.changes) {
          linked++;
          syncEventIncidentTags(eid);
        }
      }
      const totalLinked = Number(db.prepare('SELECT COUNT(*) AS c FROM plg_sirena_alert_events WHERE alert_id = ?').get(alertId)?.c || 0);
      db.prepare('UPDATE plg_sirena_alerts SET event_count = MAX(event_count, ?), updated_at = ? WHERE id = ?').run(totalLinked, now, alertId);
      if (linked > 0) {
        recordAuditAction(alertId, operatorActor(req), 'events_linked', `Привязано событий к инциденту #${alertId}: ${linked}`, now);
      }
    });
    notifyLive();
    res.json({ ok: true, linked, ...buildCasePayload(alertId) });
  }));

  router.delete('/alerts/:id/events/:eventId', asyncHandler(async (req, res) => {
    requireOperator(req);
    const alertId = parseId(req.params.id);
    const eventId = parseId(req.params.eventId);
    const info = db.prepare('DELETE FROM plg_sirena_alert_events WHERE alert_id = ? AND event_id = ?').run(alertId, eventId);
    if (!info.changes) throw new HttpError(404, 'Связь события с инцидентом не найдена');
    syncEventIncidentTags(eventId);
    recordAuditAction(alertId, operatorActor(req), 'event_unlinked', `Отвязано событие #${eventId} от инцидента #${alertId}`);
    notifyLive();
    res.json({ ok: true, ...buildCasePayload(alertId) });
  }));

  router.post('/alerts/:id/notes', asyncHandler(async (req, res) => {
    requireOperator(req);
    const alertId = parseId(req.params.id);
    const alert = db.prepare('SELECT * FROM plg_sirena_alerts WHERE id = ?').get(alertId);
    if (!alert) throw new HttpError(404, 'Инцидент не найден');
    const content = String(req.body?.content || '').trim().slice(0, 8000);
    if (!content) throw new HttpError(400, 'Текст заметки не может быть пустым');
    const title = sanitizeSingleLine(req.body?.title || '', 140);
    const now = nowIso();
    const actor = operatorActor(req);
    transaction(() => {
      db.prepare(`
        INSERT INTO plg_sirena_alert_notes (alert_id, actor, kind, title, content, created_at)
        VALUES (?, ?, 'note', ?, ?, ?)
      `).run(alertId, actor, title, content, now);
      db.prepare('UPDATE plg_sirena_alerts SET updated_at = ? WHERE id = ?').run(now, alertId);
      recordAuditAction(alertId, actor, 'note_added', `Добавлена заметка в инцидент #${alertId}`, now);
    });
    notifyLive();
    res.json({ ok: true, ...buildCasePayload(alertId) });
  }));

  router.delete('/alerts/:id/notes/:noteId', asyncHandler(async (req, res) => {
    requireOperator(req);
    const alertId = parseId(req.params.id);
    const noteId = parseId(req.params.noteId);
    const info = db.prepare('DELETE FROM plg_sirena_alert_notes WHERE id = ? AND alert_id = ?').run(noteId, alertId);
    if (!info.changes) throw new HttpError(404, 'Заметка не найдена');
    notifyLive();
    res.json({ ok: true, ...buildCasePayload(alertId) });
  }));

  router.post('/alerts/:id/triage', asyncHandler(async (req, res) => {
    requireOperator(req);
    const alertId = parseId(req.params.id);
    const alert = db.prepare('SELECT * FROM plg_sirena_alerts WHERE id = ?').get(alertId);
    if (!alert) throw new HttpError(404, 'Инцидент не найден');
    const server = loadLocalServer(alert.server_id);
    const snapshot = await ssh.runExclusive(server.id, async () => {
      const stdout = await runNodeScript(server, {
        SIRENA_MODE: 'triage',
        SIRENA_TARGET_PID: alert.pid ? String(alert.pid) : '',
        SIRENA_TARGET_IP: alert.src_ip || '',
        SIRENA_TARGET_USER: alert.username || '',
      }, 35000);
      const raw = extractMarked(stdout, TRIAGE_START, TRIAGE_END);
      const parsed = parseJsonSafe(raw, null);
      if (!parsed || typeof parsed !== 'object') {
        throw new HttpError(502, `Некорректный ответ Triage от ноды «${server.name}»`);
      }
      return parsed;
    });
    const now = nowIso();
    const actor = operatorActor(req);
    const summaryLines = [
      `Хост: ${snapshot.hostname || server.name} | ${snapshot.uptime || ''}`,
      snapshot.target_process ? `\n--- Целевой процесс ---\n${snapshot.target_process}` : '',
      snapshot.target_ip_sockets ? `\n--- Сокеты с ${alert.src_ip} ---\n${snapshot.target_ip_sockets}` : '',
      snapshot.who ? `\n--- Активные сессии (who) ---\n${snapshot.who}` : '',
      snapshot.top_processes ? `\n--- Топ процессов ---\n${snapshot.top_processes}` : '',
      snapshot.sockets ? `\n--- Сокеты (ss -tunapH) ---\n${snapshot.sockets}` : '',
      snapshot.last ? `\n--- Последние входы (last) ---\n${snapshot.last}` : '',
      snapshot.timers ? `\n--- Таймеры systemd ---\n${snapshot.timers}` : '',
    ].filter(Boolean).join('\n').slice(0, 16000);

    transaction(() => {
      db.prepare(`
        INSERT INTO plg_sirena_alert_notes (alert_id, actor, kind, title, content, created_at)
        VALUES (?, ?, 'triage', ?, ?, ?)
      `).run(alertId, actor, `On-Demand Triage: ${server.name}`, summaryLines, now);
      db.prepare('UPDATE plg_sirena_alerts SET updated_at = ? WHERE id = ?').run(now, alertId);
      recordAuditAction(alertId, actor, 'triage_collected', `Снят live-снапшот диагностики с ноды «${server.name}»`, now);
    });
    notifyLive();
    res.json({ ok: true, triage: snapshot, ...buildCasePayload(alertId) });
  }));

  router.get('/alerts/:id/export', asyncHandler(async (req, res) => {
    requireOperator(req);
    const id = parseId(req.params.id);
    const format = String(req.query.format || 'md').toLowerCase();
    const data = buildCasePayload(id);
    if (format === 'json') {
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="sirena-case-${id}.json"`);
      res.send(JSON.stringify(data, null, 2));
      return;
    }
    const a = data.alert;
    const md = [
      `# Отчёт по инциденту #${a.id}: ${a.title}`,
      '',
      `- **Статус:** ${a.status}`,
      `- **Критичность:** ${a.severity}`,
      `- **Нода:** ${a.server_name || `#${a.server_id}`}`,
      `- **Первое обнаружение:** ${a.first_seen_at}`,
      `- **Последняя активность:** ${a.last_seen_at}`,
      a.mitre_technique ? `- **MITRE ATT&CK:** ${a.mitre_tactic || ''} / ${a.mitre_technique}` : null,
      a.tags?.length ? `- **Теги:** ${a.tags.join(', ')}` : null,
      '',
      a.description ? `## Описание\n\n${a.description}\n` : null,
      a.hypothesis ? `## Гипотеза расследования\n\n${a.hypothesis}\n` : null,
      a.resolution_note ? `## Итог и выводы\n\n${a.resolution_note}\n` : null,
      '## Индикаторы (IOC)',
      `- **IP-адреса:** ${data.iocs.ips.map((x) => x.ip).join(', ') || '—'}`,
      `- **Ноды:** ${data.iocs.nodes.map((x) => x.name).join(', ') || '—'}`,
      `- **Пользователи:** ${data.iocs.users.join(', ') || '—'}`,
      `- **Процессы:** ${data.iocs.processes.join(', ') || '—'}`,
      `- **Файлы:** ${data.iocs.files.join(', ') || '—'}`,
      '',
      `## Связанные события (${data.events.length})`,
      ...data.events.slice(0, 100).map((e) => `- \`${e.ts}\` [${e.severity}] (${e.server_name || `#${e.server_id}`}) **${e.title}** — ${e.summary || ''}`),
      '',
      `## Заметки и артефакты (${data.notes.length})`,
      ...data.notes.map((n) => `### ${n.title || 'Заметка'} (${n.actor}, ${n.created_at})\n\n${n.kind === 'triage' ? `\`\`\`\n${n.content}\n\`\`\`` : n.content}\n`),
      `## Принятые меры (${data.responses.length})`,
      ...data.responses.map((r) => `- \`${r.created_at}\` (${r.actor}): ${r.action}`),
    ].filter((x) => x !== null).join('\n');
    res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="sirena-case-${id}.md"`);
    res.send(md);
  }));

  // ---- Кросс-нодовый Pivot по IP и Глобальный бан (v1.4.0) ----

  router.get('/pivot/ip/:ip', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const ip = String(req.params.ip || '').trim();
    if (!isIP(ip)) throw new HttpError(400, 'Некорректный IP-адрес');
    const settings = getSettings();
    const eventsRows = db.prepare(`
      SELECT e.id, e.server_id, s.name AS server_name, e.ts, e.category, e.event_type, e.severity, e.title, e.summary, e.dst_port, e.username, e.count
      FROM plg_sirena_events e
      LEFT JOIN servers s ON s.id = e.server_id
      WHERE e.src_ip = ?
      ORDER BY e.ts DESC, e.id DESC
      LIMIT 100
    `).all(ip);
    const alertsRows = db.prepare(`
      SELECT a.id, a.server_id, s.name AS server_name, a.severity, a.status, a.title, a.first_seen_at, a.last_seen_at, a.event_count
      FROM plg_sirena_alerts a
      LEFT JOIN servers s ON s.id = a.server_id
      WHERE a.src_ip = ?
      ORDER BY a.last_seen_at DESC
      LIMIT 50
    `).all(ip);
    const blocksRows = db.prepare(`
      SELECT b.*, s.name AS server_name
      FROM plg_sirena_blocks b
      LEFT JOIN servers s ON s.id = b.server_id
      WHERE b.ip = ? AND b.active = 1
    `).all(ip);
    const nodeSummary = db.prepare(`
      SELECT e.server_id, COALESCE(s.name, '#' || e.server_id) AS server_name,
        COALESCE(SUM(e.count), 0) AS events, MIN(e.ts) AS first_seen, MAX(e.ts) AS last_seen
      FROM plg_sirena_events e
      LEFT JOIN servers s ON s.id = e.server_id
      WHERE e.src_ip = ?
      GROUP BY e.server_id
      ORDER BY events DESC
    `).all(ip);
    res.json({
      ip,
      is_protected: isProtectedIp(ip, settings.allowlist_ips),
      nodes: nodeSummary,
      events: eventsRows,
      alerts: alertsRows,
      active_blocks: blocksRows,
    });
  }));

  router.post('/response/block-ip-global', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const ip = String(req.body?.ip || '').trim();
    if (!isIP(ip)) throw new HttpError(400, 'Некорректный IP-адрес');
    const settings = getSettings();
    if (isProtectedIp(ip, settings.allowlist_ips)) {
      throw new HttpError(400, 'Этот IP защищён (локальный, служебный или в белом списке)');
    }
    const ttlMinutes = req.body?.ttl_minutes ? clampInt(req.body.ttl_minutes, 1, 525600, 1440) : 0;
    const reason = sanitizeSingleLine(req.body?.reason || 'Глобальная блокировка Сирены', 240);
    const actor = operatorActor(req);
    const servers = db.prepare(`
      SELECT s.* FROM servers s
      JOIN plg_sirena_nodes n ON n.server_id = s.id
      WHERE n.installed = 1 AND s.remote_panel_id IS NULL
      ORDER BY s.id ASC
    `).all();
    const blocked = [];
    const failed = [];
    for (const server of servers) {
      try {
        const outcome = await ssh.runExclusive(server.id, async () => {
          const result = await blockTargets(server, [ip], ttlMinutes, reason, actor);
          const item = result.get(ip);
          if (!item || item.error) {
            throw new HttpError(502, item?.error || 'Нода не подтвердила блокировку');
          }
          const saved = db.prepare('SELECT backend FROM plg_sirena_blocks WHERE server_id = ? AND ip = ? AND active = 1').get(server.id, ip);
          return saved?.backend || 'nftables';
        });
        blocked.push({ server_id: server.id, name: server.name, backend: outcome });
        logEvent('warn', `Сирена: глобально заблокирован IP ${ip} на ноде «${server.name}» (${reason})`, server.id);
      } catch (err) {
        failed.push({ server_id: server.id, name: server.name, error: err instanceof Error ? err.message : String(err) });
      }
    }
    recordAuditAction(null, actor, 'global_block_ip', `Глобальный бан ${ip}: заблокировано на ${blocked.length} нод(ах), ошибок: ${failed.length}`);
    notifyLive();
    res.json({ ok: true, ip, blocked, failed });
  }));

  // ---- Пользовательские правила корреляции (v1.4.0) ----

  router.get('/rules', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const rows = db.prepare(`
      SELECT r.*, s.name AS server_name
      FROM plg_sirena_custom_rules r
      LEFT JOIN servers s ON s.id = r.server_id
      ORDER BY r.id DESC
    `).all();
    res.json({ rules: rows });
  }));

  router.post('/rules', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const b = req.body || {};
    const name = sanitizeSingleLine(b.name || '', 120);
    if (!name) throw new HttpError(400, 'Укажите название правила');
    const serverId = b.server_id ? parseId(b.server_id) : null;
    const category = b.category && VALID_CATEGORIES.has(String(b.category)) ? String(b.category) : null;
    const eventType = b.event_type ? sanitizeSingleLine(b.event_type, 64) : null;
    const matchText = sanitizeSingleLine(b.match_text || '', 240);
    if (!category && !eventType && !matchText) {
      throw new HttpError(400, 'Укажите хотя бы одно условие (категория, тип события или текст)');
    }
    const threshold = clampInt(b.threshold, 1, 1000, 1);
    const windowSec = clampInt(b.window_sec, 10, 86400, 300);
    const severity = VALID_SEVERITIES.has(String(b.severity || '')) ? String(b.severity) : 'medium';
    const mitreTactic = b.mitre_tactic ? sanitizeSingleLine(b.mitre_tactic, 64) : null;
    const mitreTechnique = b.mitre_technique ? sanitizeSingleLine(b.mitre_technique, 32) : null;
    const notifyTg = b.notify_tg === false ? 0 : 1;
    const now = nowIso();
    const ins = db.prepare(`
      INSERT INTO plg_sirena_custom_rules
        (name, enabled, server_id, category, event_type, match_text, threshold, window_sec, severity, mitre_tactic, mitre_technique, notify_tg, hit_count, created_at)
      VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
    `).run(name, serverId, category, eventType, matchText, threshold, windowSec, severity, mitreTactic, mitreTechnique, notifyTg, now);
    const rule = db.prepare('SELECT * FROM plg_sirena_custom_rules WHERE id = ?').get(ins.lastInsertRowid);
    recordAuditAction(null, operatorActor(req), 'custom_rule_created', `Создано правило корреляции «${name}»`, now);
    notifyLive();
    res.json({ ok: true, rule });
  }));

  router.patch('/rules/:id', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const id = parseId(req.params.id);
    const existing = db.prepare('SELECT * FROM plg_sirena_custom_rules WHERE id = ?').get(id);
    if (!existing) throw new HttpError(404, 'Правило не найдено');
    const b = req.body || {};
    const name = b.name !== undefined ? (sanitizeSingleLine(b.name, 120) || existing.name) : existing.name;
    const enabled = b.enabled !== undefined ? (b.enabled ? 1 : 0) : existing.enabled;
    const severity = b.severity && VALID_SEVERITIES.has(String(b.severity)) ? String(b.severity) : existing.severity;
    const threshold = b.threshold !== undefined ? clampInt(b.threshold, 1, 1000, existing.threshold) : existing.threshold;
    const windowSec = b.window_sec !== undefined ? clampInt(b.window_sec, 10, 86400, existing.window_sec) : existing.window_sec;
    const notifyTg = b.notify_tg !== undefined ? (b.notify_tg ? 1 : 0) : existing.notify_tg;
    db.prepare(`
      UPDATE plg_sirena_custom_rules
      SET name = ?, enabled = ?, severity = ?, threshold = ?, window_sec = ?, notify_tg = ?
      WHERE id = ?
    `).run(name, enabled, severity, threshold, windowSec, notifyTg, id);
    notifyLive();
    res.json({ ok: true, rule: db.prepare('SELECT * FROM plg_sirena_custom_rules WHERE id = ?').get(id) });
  }));

  router.delete('/rules/:id', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const id = parseId(req.params.id);
    const info = db.prepare('DELETE FROM plg_sirena_custom_rules WHERE id = ?').run(id);
    if (!info.changes) throw new HttpError(404, 'Правило не найдено');
    notifyLive();
    res.json({ ok: true });
  }));

  return () => {
    pollRunning = false;
  };
}

// Used by scripts/build-sirena-midnight.mjs at release time.
export { DEPLOY_SCRIPT, AGENT_SCRIPT, AGENT_VERSION };
